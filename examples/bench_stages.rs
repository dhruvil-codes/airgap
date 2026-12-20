//! Loopback-only provider benchmarks. Never loads credentials or executes guest commands.
use airgap::{
    config::Config,
    gmi::{
        agentbox::{pack_files, AgentBox, Files, MAX_FILES_BYTES},
        http_client,
        maas::Maas,
    },
    tools::{pr, sandbox, supply},
};
use axum::{body::Bytes, extract::State, http::Uri, routing::any, Router};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    sync::{
        atomic::{AtomicUsize, Ordering::SeqCst},
        Arc,
    },
    time::{Duration, Instant},
};

#[derive(Default)]
struct Meter {
    count: AtomicUsize,
    tx: AtomicUsize,
    rx: AtomicUsize,
    active: AtomicUsize,
    peak: AtomicUsize,
}

async fn respond(State(m): State<Arc<Meter>>, uri: Uri, body: Bytes) -> String {
    let path = uri.path();
    m.count.fetch_add(1, SeqCst);
    m.tx.fetch_add(body.len(), SeqCst);
    m.peak.fetch_max(m.active.fetch_add(1, SeqCst) + 1, SeqCst);
    tokio::time::sleep(Duration::from_millis(5)).await;
    let data = match path {
        "/deployments" if body.is_empty() => json!([]),
        "/deployments" => json!({"slug":"fixture","template_build_status":"ready"}),
        "/deployments/fixture/tasks" => json!({"task_id":"box"}),
        "/tasks/box" => json!({"task_status":"running"}),
        "/tasks/box/files" => json!([]),
        "/tasks/box/executions" => {
            json!({"execution_id":"run","status":"completed","exit_code":0,"stdout":"done"})
        }
        "/chat/completions" => {
            json!({"choices":[{"finish_reason":"stop","message":{"content":r#"{"is_safe":true,"threat_level":"clean","findings":[]}"#}}]})
        }
        "/repos/demo/repo/pulls/1" => {
            json!({"title":"update","head":{"sha":"b".repeat(40)},"changed_files":12})
        }
        "/repos/demo/repo/pulls/1/files" => json!((0..12)
            .map(
                |i| json!({"filename":format!("app{i}/package.json"),"patch":"@@ -0,0 +1 @@\n+{}"})
            )
            .collect::<Vec<_>>()),
        _ if path.starts_with("/repos/demo/repo/contents/") => {
            json!({"dependencies":{"widget":"1.2.3"}})
        }
        "/v1/querybatch" => {
            let request: Value = serde_json::from_slice(&body).unwrap();
            let n = request["queries"].as_array().unwrap().len();
            json!({"results":(0..n).map(|i|json!({"vulns":[{"id":format!("GHSA-{i}")}]})).collect::<Vec<_>>()})
        }
        _ if path.starts_with("/v1/vulns/") => {
            json!({"database_specific":{"severity":"LOW"},"summary":"fixture"})
        }
        _ if path.starts_with("/module-") => {
            json!({"versions":{"1.2.3":{}},"time":{"1.2.3":"2021-01-01T00:00:00Z"}})
        }
        _ => panic!("unexpected route: {path}"),
    };
    let output = data.to_string();
    m.rx.fetch_add(output.len(), SeqCst);
    m.active.fetch_sub(1, SeqCst);
    output
}

async fn snapshots(agent: &AgentBox, meter: &Meter, repeats: usize) -> anyhow::Result<()> {
    for (count, size) in [(8, 32768), (256, 1048576), (2000, MAX_FILES_BYTES)] {
        let mut files = Files::new();
        for i in 0..count {
            let name = format!("src/module{i}.js");
            let len = size / count + usize::from(i < size % count) - name.len();
            let mut body = String::new();
            while body.len() < len {
                body.push_str(&format!("export const item{} = {i};\n", body.len()));
            }
            body.truncate(len);
            files.insert(name, body);
        }
        for i in 0..=repeats {
            let mut request: sandbox::SandboxRequest =
                serde_json::from_value(json!({"command":"echo done","timeout_secs":30}))?;
            request.files = Some(files.clone());
            let start = Instant::now();
            let run = sandbox::run(agent, request, 30).await?;
            let elapsed = start.elapsed().as_secs_f64() * 1000.0;
            assert!(run.execution.passed);
            assert_eq!(run.manifest.snapshot_file_count, count);
            let start = Instant::now();
            let packed = pack_files(&files)?;
            println!(
                "snapshot {count} {i} {elapsed:.3} {:.3} {} {} {} {}",
                start.elapsed().as_secs_f64() * 1000.0,
                packed.len(),
                meter.count.swap(0, SeqCst),
                meter.tx.swap(0, SeqCst),
                meter.rx.swap(0, SeqCst)
            );
        }
    }
    Ok(())
}

#[tokio::main(worker_threads = 2)]
async fn main() -> anyhow::Result<()> {
    let meter = Arc::new(Meter::default());
    let app = Router::new()
        .fallback(any(respond))
        .with_state(meter.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let url = format!("http://{}", listener.local_addr()?);
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let mut cfg = Config::from_values(BTreeMap::new())?;
    cfg.agentbox_base_url = url.clone();
    cfg.maas_base_url = url.clone();
    cfg.osv_api_url = url.clone();
    cfg.maas_key = Some("fixture".into());
    cfg.agentbox_key = Some("fixture".into());
    let cfg = Arc::new(cfg);
    let client = http_client()?;
    let agent = AgentBox::new(client.clone(), cfg.clone());
    let maas = Maas::new(client.clone(), cfg);
    let repeats: usize = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "100".into())
        .parse()?;
    if std::env::args().nth(2).as_deref() == Some("snapshots") {
        let result = snapshots(&agent, &meter, repeats).await;
        agent.shutdown().await;
        return result;
    }
    let mut kept = None;
    for case in ["fresh", "kept", "registry", "advisories", "pr"] {
        for i in 0..=repeats {
            let start = Instant::now();
            match case {
                "fresh" | "kept" => {
                    let mut args = json!({"command":"echo done","timeout_secs":30});
                    if let Some(id) = &kept {
                        args["sandbox_id"] = json!(id);
                    } else {
                        args["files"] = json!({"src/index.js":"export default 42;\n".repeat(4096)});
                        if case == "kept" {
                            args["keep_alive_secs"] = json!(600);
                        }
                    }
                    let run = sandbox::run(&agent, serde_json::from_value(args)?, 30).await?;
                    assert!(run.execution.passed);
                    kept = run.sandbox.map(|s| s.sandbox_id);
                }
                "pr" => {
                    let request = pr::PrVerifyRequest {
                        repo: Some("demo/repo".into()),
                        pr_number: Some(1),
                        timeout_secs: Some(30),
                        ..Default::default()
                    };
                    let result = pr::verify_pr_with_api_base(
                        &client, &url, None, &agent, &maas, "fixture", 30, request,
                    )
                    .await?;
                    assert_eq!(result.audited_manifests.len(), 12);
                    assert!(result.warnings.is_empty() && result.supply_audit.osv_scanned);
                    assert_eq!(result.supply_audit.osv_queries, 12);
                }
                _ => {
                    let deps: BTreeMap<_, _> =
                        (0..30).map(|i| (format!("module-{i}"), "1.2.3")).collect();
                    let result = supply::audit_online(
                        &client,
                        &url,
                        &url,
                        supply::SupplyRequest {
                            manifest_type: supply::ManifestType::Npm,
                            manifest_content: json!({"dependencies":deps}).to_string(),
                            reputation: case == "registry",
                            osv: case == "advisories",
                            cargo_build_rs: None,
                        },
                    )
                    .await?;
                    assert_eq!(
                        result.advisories.len(),
                        if case == "registry" { 0 } else { 30 }
                    );
                }
            }
            println!(
                "{case} {i} {:.3} {} {} {} {}",
                start.elapsed().as_secs_f64() * 1000.0,
                meter.count.swap(0, SeqCst),
                meter.tx.swap(0, SeqCst),
                meter.rx.swap(0, SeqCst),
                meter.peak.swap(0, SeqCst)
            );
        }
        if let Some(id) = kept.take() {
            let start = Instant::now();
            agent.close_kept(&id).await?;
            println!(
                "close 0 {:.3} {} {} {} {}",
                start.elapsed().as_secs_f64() * 1000.0,
                meter.count.swap(0, SeqCst),
                meter.tx.swap(0, SeqCst),
                meter.rx.swap(0, SeqCst),
                meter.peak.swap(0, SeqCst)
            );
        }
    }
    agent.shutdown().await;
    Ok(())
}
