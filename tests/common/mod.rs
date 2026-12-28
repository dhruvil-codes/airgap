#![allow(dead_code)]

use std::{
    collections::BTreeMap,
    io::Read,
    sync::{Arc, Mutex},
};

use airgap::config::Config;
use serde_json::{json, Value};
use wiremock::{
    matchers::{body_partial_json, header, method, path, path_regex, query_param},
    Mock, MockServer, Request, Respond, ResponseTemplate,
};

pub fn config(server: &MockServer) -> Arc<Config> {
    let mut config = Config::from_values(BTreeMap::from([(
        "AIRGAP_SANDBOX_BACKEND".into(),
        "agentbox".into(),
    )]))
    .unwrap();
    // Loopback HTTP is injected only by test code, never accepted by env discovery.
    config.agentbox_base_url = server.uri();
    config.maas_base_url = server.uri();
    config.osv_api_url = server.uri();
    config.agentbox_key = Some("test-compute-key".into());
    config.maas_key = Some("test-inference-key".into());
    Arc::new(config)
}

pub const RUST_TEMPLATE: &str = "airgap-docker-io-library-rust-1-bookworm-gmi.sandbox.medium";
pub const COMMAND_ARCHIVE: &str = "/tmp/airgap-cmd.tar.gz";
pub const RUN_COMMAND_SCRIPT: &str =
    "tar -xzf /tmp/airgap-cmd.tar.gz -C /tmp && sh /tmp/airgap-cmd.sh";
pub const RUN_SCRIPT: &str = "tar -xzf /tmp/airgap-run.tar.gz -C /tmp && sh /tmp/airgap-run.sh";

/// The single script inside a multipart upload of a gzip tar archive.
pub fn archived_script(request: &Request) -> String {
    let body = &request.body;
    let start = body.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
    let end = body.windows(4).rposition(|w| w == b"\r\n--").unwrap();
    let mut archive = tar::Archive::new(flate2::read::GzDecoder::new(&body[start..end]));
    let mut entry = archive.entries().unwrap().next().unwrap().unwrap();
    let mut script = String::new();
    entry.read_to_string(&mut script).unwrap();
    script
}

pub fn is_command_script(request: &Request) -> bool {
    request.method.as_str() == "POST"
        && request.url.path().ends_with("/files")
        && request
            .url
            .query_pairs()
            .any(|(key, value)| key == "path" && value == COMMAND_ARCHIVE)
}

/// Decoded scripts of every command-archive upload, in order.
pub fn command_scripts(requests: &[Request]) -> Vec<String> {
    requests
        .iter()
        .filter(|r| is_command_script(r))
        .map(archived_script)
        .collect()
}

pub fn execution_commands(requests: &[Request]) -> Vec<String> {
    requests
        .iter()
        .filter(|r| r.method.as_str() == "POST" && r.url.path().ends_with("/executions"))
        .map(|r| {
            r.body_json::<Value>().unwrap()["command"]
                .as_str()
                .unwrap()
                .to_owned()
        })
        .collect()
}

/// Accepts command-script uploads and remembers the latest one, so an executions
/// responder can route on the user command that `RUN_COMMAND_SCRIPT` will run.
#[derive(Clone, Default)]
pub struct LastScript(Arc<Mutex<String>>);

impl LastScript {
    pub fn get(&self) -> String {
        self.0.lock().unwrap().clone()
    }
}

impl Respond for LastScript {
    fn respond(&self, request: &Request) -> ResponseTemplate {
        *self.0.lock().unwrap() = archived_script(request);
        ResponseTemplate::new(200).set_body_json(json!([]))
    }
}

pub async fn lifecycle(server: &MockServer) {
    lifecycle_with_task_delete(server, ResponseTemplate::new(204)).await;
}

/// Templates must stay warm: any template deletion fails the test on drop.
pub async fn forbid_template_deletion(server: &MockServer) {
    Mock::given(method("DELETE"))
        .and(path_regex("^/deployments"))
        .respond_with(ResponseTemplate::new(204))
        .expect(0)
        .mount(server)
        .await;
}

pub async fn no_templates(server: &MockServer) {
    Mock::given(method("GET"))
        .and(path("/deployments"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([])))
        .expect(1)
        .mount(server)
        .await;
}

pub async fn lifecycle_with_task_delete(server: &MockServer, task_delete: impl Respond + 'static) {
    no_templates(server).await;
    lifecycle_from_template(server, task_delete).await;
    Mock::given(method("POST"))
        .and(path("/deployments"))
        .and(header("authorization", "Bearer test-compute-key"))
        .and(body_partial_json(
            json!({"runtime":"sandbox", "env":[], "ports":[]}),
        ))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({"slug":"test-agent","template_build_status":"ready"})),
        )
        .expect(1)
        .mount(server)
        .await;
}

/// Everything after a ready template: task launch, upload and task deletion.
pub async fn lifecycle_from_template(server: &MockServer, task_delete: impl Respond + 'static) {
    forbid_template_deletion(server).await;
    Mock::given(method("POST"))
        .and(path("/deployments/test-agent/tasks"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"task_id":"test-box"})))
        .expect(1)
        .mount(server)
        .await;
    Mock::given(method("GET"))
        .and(path("/tasks/test-box"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"task_status":"running"})))
        .expect(1)
        .mount(server)
        .await;
    Mock::given(method("POST"))
        .and(path("/tasks/test-box/files"))
        .and(query_param("path", "/tmp/airgap-input.tar.gz"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([])))
        .expect(1)
        .mount(server)
        .await;
    Mock::given(method("POST"))
        .and(path("/tasks/test-box/files"))
        .and(query_param("path", COMMAND_ARCHIVE))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([])))
        .expect(1)
        .mount(server)
        .await;
    Mock::given(method("DELETE"))
        .and(path("/tasks/test-box"))
        .respond_with(task_delete)
        .mount(server)
        .await;
}

pub fn deletions(requests: &[Request]) -> Vec<String> {
    requests
        .iter()
        .filter(|r| r.method.as_str() == "DELETE")
        .map(|r| r.url.path().to_owned())
        .collect()
}

pub fn body_of(requests: &[Request], verb: &str, url: &str) -> Value {
    requests
        .iter()
        .find(|r| r.method.as_str() == verb && r.url.path() == url)
        .unwrap()
        .body_json()
        .unwrap()
}

pub async fn executions(server: &MockServer, code: i32, stdout: &str, pending: bool) {
    Mock::given(method("POST"))
        .and(path("/tasks/test-box/executions"))
        .and(body_partial_json(json!({"wait":false})))
        .respond_with(|request: &Request| {
            let value: Value = request.body_json().unwrap();
            let setup = value["command"].as_str().unwrap().starts_with("mkdir -p");
            ResponseTemplate::new(202).set_body_json(
                json!({"execution_id":if setup {"setup"} else {"run"},"status":"running"}),
            )
        })
        .expect(2)
        .mount(server)
        .await;
    Mock::given(method("GET"))
        .and(path("/tasks/test-box/executions/setup"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({"status":"completed","exit_code":0})),
        )
        .expect(1)
        .mount(server)
        .await;
    let response = if pending {
        json!({"status":"running"})
    } else {
        json!({"status":"completed","exit_code":code,"stdout":stdout,"stderr":""})
    };
    Mock::given(method("GET"))
        .and(path("/tasks/test-box/executions/run"))
        .respond_with(ResponseTemplate::new(200).set_body_json(response))
        .mount(server)
        .await;
}

/// Every file inside a multipart gzip tar upload, by name.
pub fn archived_files(request: &Request) -> BTreeMap<String, String> {
    let body = &request.body;
    let start = body.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
    let end = body.windows(4).rposition(|w| w == b"\r\n--").unwrap();
    let mut archive = tar::Archive::new(flate2::read::GzDecoder::new(&body[start..end]));
    archive
        .entries()
        .unwrap()
        .map(|entry| {
            let mut entry = entry.unwrap();
            let name = entry.path().unwrap().to_string_lossy().into_owned();
            let mut text = String::new();
            entry.read_to_string(&mut text).unwrap();
            (name, text)
        })
        .collect()
}
