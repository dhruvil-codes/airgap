use anyhow::{Context, Result};
use rmcp::schemars;
use serde::{Deserialize, Serialize};

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "lowercase")]
#[schemars(inline)]
pub enum ManifestType {
    Npm,
    Python,
    Cargo,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SupplyRequest {
    /// Manifest format: "npm" for package.json, "python" for requirements.txt, "cargo" for Cargo.toml.
    pub manifest_type: ManifestType,
    /// Full raw text of the manifest file (not a path). Parsed locally; nothing is sent to the network.
    pub manifest_content: String,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RiskScore {
    Low,
    High,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct SupplyResult {
    pub risk_score: RiskScore,
    pub flagged_scripts: Vec<String>,
    pub limitations: String,
}

pub fn audit(request: SupplyRequest) -> Result<SupplyResult> {
    crate::check_text(&request.manifest_content)?;
    let mut flagged = Vec::new();
    match request.manifest_type {
        ManifestType::Npm => {
            let manifest: serde_json::Value =
                serde_json::from_str(&request.manifest_content).context("invalid package.json")?;
            anyhow::ensure!(manifest.is_object(), "package.json must be an object");
            if let Some(scripts) = manifest.get("scripts") {
                let scripts = scripts
                    .as_object()
                    .context("npm scripts must be an object")?;
                for (name, value) in scripts {
                    let script = value.as_str().context("npm script must be a string")?;
                    if matches!(
                        name.as_str(),
                        "preinstall" | "install" | "postinstall" | "prepare"
                    ) || dangerous(script)
                    {
                        flagged.push(format!(
                            "npm script {name}: {}",
                            super::secrets::redact(script).sanitized_text
                        ));
                    }
                }
            }
            if let Some(dependencies) = manifest.as_object() {
                for key in [
                    "dependencies",
                    "devDependencies",
                    "optionalDependencies",
                    "peerDependencies",
                ] {
                    if let Some(values) = dependencies.get(key).and_then(|v| v.as_object()) {
                        for (name, value) in values {
                            if value.as_str().is_some_and(remote) {
                                flagged.push(format!(
                                    "{key}/{name}: remote or local dependency requires review"
                                ));
                            }
                            if let Some(target) = typosquat(&ManifestType::Npm, name) {
                                flagged.push(format!(
                                    "{key}/{name}: possible typosquat of popular package `{target}`; confirm the name"
                                ));
                            }
                        }
                    }
                }
            }
        }
        ManifestType::Python => {
            for (index, line) in request.manifest_content.lines().enumerate() {
                let line = line.trim();
                if !line.is_empty()
                    && !line.starts_with('#')
                    && (remote(line)
                        || line.contains("--extra-index-url")
                        || line.contains("--index-url")
                        || line.starts_with("-r")
                        || line.starts_with("--requirement")
                        || line.starts_with("-c")
                        || line.starts_with("--constraint")
                        || line.contains("--trusted-host"))
                {
                    flagged.push(format!("requirements.txt line {}: external source, include, or index requires review", index + 1));
                }
                if line.starts_with('-') || line.starts_with('#') {
                    continue;
                }
                if let Some(name) = python_requirement_name(line) {
                    if let Some(target) = typosquat(&ManifestType::Python, name) {
                        flagged.push(format!(
                            "requirements.txt line {}: `{name}` is a possible typosquat of popular package `{target}`; confirm the name",
                            index + 1
                        ));
                    }
                }
            }
        }
        ManifestType::Cargo => {
            let manifest: toml::Value =
                toml::from_str(&request.manifest_content).context("invalid Cargo.toml")?;
            if let Some(build) = manifest.get("package").and_then(|v| v.get("build")) {
                if build.as_bool() != Some(false) {
                    flagged.push("package.build: build script executes code".into());
                }
            }
            for key in [
                "dependencies",
                "dev-dependencies",
                "build-dependencies",
                "patch",
                "replace",
                "target",
                "workspace",
            ] {
                if let Some(value) = manifest.get(key) {
                    inspect_cargo(key, value, &mut flagged);
                }
            }
            for (path, name) in cargo_dependencies(&manifest) {
                if let Some(target) = typosquat(&ManifestType::Cargo, &name) {
                    flagged.push(format!(
                        "{path}: `{name}` is a possible typosquat of popular crate `{target}`; confirm the name"
                    ));
                }
            }
        }
    }
    Ok(SupplyResult {
        risk_score: if flagged.is_empty() { RiskScore::Low } else { RiskScore::High },
        flagged_scripts: flagged,
        limitations: "Manifest heuristics only; low does not mean safe. Typosquat checks cover one-edit look-alikes of an embedded list of popular names. No advisory database, package source, transitive dependency, implicit Cargo build.rs, or Python build backend inspection.".into(),
    })
}

fn inspect_cargo(path: &str, value: &toml::Value, flags: &mut Vec<String>) {
    if path == "build-dependencies" || path.ends_with("/build-dependencies") {
        flags.push(format!("{path}: dependencies execute at build time"));
    }
    if let Some(table) = value.as_table() {
        for (key, value) in table {
            let path = format!("{path}/{key}");
            if matches!(key.as_str(), "git" | "path" | "registry") {
                flags.push(format!(
                    "{path}: alternate dependency source requires review"
                ));
            }
            inspect_cargo(&path, value, flags);
        }
    }
}

fn remote(value: &str) -> bool {
    let value = value.to_ascii_lowercase();
    [
        "http://",
        "https://",
        "git+",
        "git://",
        "github:",
        "file:",
        "../",
        "./",
        " @ ",
        "-e ",
        "--editable",
    ]
    .iter()
    .any(|needle| value.contains(needle))
}

fn dangerous(value: &str) -> bool {
    let value = value.to_ascii_lowercase();
    [
        "curl ",
        "wget ",
        "powershell",
        "invoke-webrequest",
        "eval(",
        "base64",
        "chmod +x",
        "child_process",
        "/dev/tcp",
    ]
    .iter()
    .any(|needle| value.contains(needle))
}

fn normalize(manifest_type: &ManifestType, name: &str) -> String {
    let name = name.trim().to_ascii_lowercase();
    match manifest_type {
        ManifestType::Npm => name,
        ManifestType::Cargo => name.replace('_', "-"),
        ManifestType::Python => name
            .split(['-', '_', '.'])
            .filter(|part| !part.is_empty())
            .collect::<Vec<_>>()
            .join("-"),
    }
}

/// Short names are skipped on both sides: at four characters or fewer, one edit lands on
/// too many unrelated real packages (`qs`/`ms`, `http`/`https`).
fn typosquat(manifest_type: &ManifestType, name: &str) -> Option<&'static str> {
    let popular = match manifest_type {
        ManifestType::Npm => POPULAR_NPM,
        ManifestType::Python => POPULAR_PYPI,
        ManifestType::Cargo => POPULAR_CRATES,
    };
    let name = normalize(manifest_type, name);
    if name.chars().count() < 5
        || popular
            .iter()
            .any(|known| normalize(manifest_type, known) == name)
    {
        return None;
    }
    popular.iter().copied().find(|known| {
        let known = normalize(manifest_type, known);
        known.chars().count() >= 5 && one_edit_apart(&name, &known)
    })
}

/// One substitution, insertion, deletion, or adjacent transposition.
fn one_edit_apart(a: &str, b: &str) -> bool {
    let a: Vec<char> = a.chars().collect();
    let b: Vec<char> = b.chars().collect();
    if a.len() == b.len() {
        let diff: Vec<usize> = (0..a.len()).filter(|&i| a[i] != b[i]).collect();
        return match diff.as_slice() {
            [_] => true,
            [i, j] => *j == i + 1 && a[*i] == b[*j] && a[*j] == b[*i],
            _ => false,
        };
    }
    let (long, short) = if a.len() > b.len() {
        (&a, &b)
    } else {
        (&b, &a)
    };
    if long.len() - short.len() != 1 {
        return false;
    }
    let i = (0..short.len())
        .find(|&i| long[i] != short[i])
        .unwrap_or(short.len());
    long[i + 1..] == short[i..]
}

fn cargo_dependencies(manifest: &toml::Value) -> Vec<(String, String)> {
    const KINDS: [&str; 3] = ["dependencies", "dev-dependencies", "build-dependencies"];
    let mut tables: Vec<(String, &toml::Value)> = KINDS
        .iter()
        .filter_map(|kind| manifest.get(*kind).map(|t| (kind.to_string(), t)))
        .collect();
    if let Some(t) = manifest
        .get("workspace")
        .and_then(|w| w.get("dependencies"))
    {
        tables.push(("workspace/dependencies".into(), t));
    }
    if let Some(targets) = manifest.get("target").and_then(|t| t.as_table()) {
        for (cfg, target) in targets {
            for kind in KINDS {
                if let Some(t) = target.get(kind) {
                    tables.push((format!("target/{cfg}/{kind}"), t));
                }
            }
        }
    }
    let mut names = Vec::new();
    for (path, table) in tables {
        for (key, value) in table.as_table().into_iter().flatten() {
            // `package = "..."` renames a dependency; the registry fetches that crate.
            let name = value.get("package").and_then(|p| p.as_str()).unwrap_or(key);
            names.push((format!("{path}/{key}"), name.to_string()));
        }
    }
    names
}

fn python_requirement_name(line: &str) -> Option<&str> {
    let end = line
        .find(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.')))
        .unwrap_or(line.len());
    (end > 0).then(|| &line[..end])
}

const POPULAR_NPM: &[&str] = &[
    "lodash",
    "react",
    "react-dom",
    "react-is",
    "preact",
    "express",
    "axios",
    "chalk",
    "commander",
    "debug",
    "moment",
    "request",
    "async",
    "bluebird",
    "underscore",
    "classnames",
    "prop-types",
    "webpack",
    "webpack-cli",
    "typescript",
    "babel-core",
    "@babel/core",
    "eslint",
    "tslint",
    "prettier",
    "jest",
    "mocha",
    "chai",
    "angular",
    "jquery",
    "rxjs",
    "tslib",
    "yargs",
    "minimist",
    "rimraf",
    "mkdirp",
    "fs-extra",
    "body-parser",
    "dotenv",
    "jsonwebtoken",
    "bcrypt",
    "bcryptjs",
    "mongoose",
    "mongodb",
    "mysql",
    "mysql2",
    "redis",
    "ioredis",
    "socket.io",
    "node-fetch",
    "cross-env",
    "cross-spawn",
    "nodemon",
    "colors",
    "color",
    "semver",
    "inquirer",
    "eventemitter3",
    "core-js",
    "regenerator-runtime",
    "svelte",
    "rollup",
    "esbuild",
    "parcel",
    "gulp",
    "grunt",
    "karma",
    "sinon",
    "supertest",
    "cheerio",
    "puppeteer",
    "playwright",
    "electron",
    "ramda",
    "immutable",
    "redux",
    "react-redux",
    "react-router",
    "react-router-dom",
    "styled-components",
    "tailwindcss",
    "postcss",
    "autoprefixer",
    "chart.js",
    "dayjs",
    "date-fns",
    "luxon",
    "validator",
    "handlebars",
    "mustache",
    "marked",
    "highlight.js",
    "nanoid",
    "shortid",
    "crypto-js",
    "js-yaml",
    "xml2js",
    "form-data",
    "multer",
    "morgan",
    "winston",
    "helmet",
    "passport",
    "sequelize",
    "typeorm",
    "prisma",
    "graphql",
    "apollo-server",
    "firebase",
    "aws-sdk",
    "stripe",
    "twilio",
    "discord.js",
    "openai",
    "react-native",
    "expo",
    "ts-node",
    "@types/node",
    "@types/react",
    "vitest",
    "cypress",
    "husky",
    "lint-staged",
    "concurrently",
    "npm-run-all",
    "http-proxy",
    "http-server",
    "execa",
    "shelljs",
    "chokidar",
    "through2",
    "readable-stream",
    "safe-buffer",
    "string-width",
    "strip-ansi",
    "ansi-regex",
    "ansi-styles",
    "supports-color",
    "escape-string-regexp",
    "picocolors",
    "kleur",
    "archiver",
    "sharp",
    "canvas",
    "event-stream",
    "ua-parser-js",
    "node-ipc",
    "faker",
    "@faker-js/faker",
    "left-pad",
    "is-number",
    "lerna",
    "turbo",
    "next",
    "nuxt",
    "vite",
    "uuid",
    "glob",
    "cors",
    "zod",
    "three",
    "d3",
];

const POPULAR_PYPI: &[&str] = &[
    "requests",
    "numpy",
    "pandas",
    "scipy",
    "matplotlib",
    "seaborn",
    "scikit-learn",
    "tensorflow",
    "torch",
    "torchvision",
    "keras",
    "flask",
    "django",
    "fastapi",
    "uvicorn",
    "gunicorn",
    "celery",
    "redis",
    "boto3",
    "botocore",
    "s3transfer",
    "urllib3",
    "certifi",
    "charset-normalizer",
    "chardet",
    "setuptools",
    "wheel",
    "packaging",
    "pyparsing",
    "attrs",
    "click",
    "jinja2",
    "markupsafe",
    "werkzeug",
    "itsdangerous",
    "pyyaml",
    "pyaml",
    "python-dateutil",
    "tzdata",
    "typing-extensions",
    "pydantic",
    "sqlalchemy",
    "alembic",
    "psycopg",
    "psycopg2",
    "psycopg2-binary",
    "pymysql",
    "pymssql",
    "mysqlclient",
    "pymongo",
    "beautifulsoup4",
    "html5lib",
    "selenium",
    "scrapy",
    "pillow",
    "opencv-python",
    "pytest",
    "pytest-cov",
    "coverage",
    "black",
    "flake8",
    "pylint",
    "isort",
    "pre-commit",
    "virtualenv",
    "poetry",
    "aiohttp",
    "httplib2",
    "requests-oauthlib",
    "oauthlib",
    "cryptography",
    "pyjwt",
    "paramiko",
    "bcrypt",
    "pynacl",
    "pycparser",
    "protobuf",
    "grpcio",
    "google-auth",
    "google-api-core",
    "openai",
    "anthropic",
    "langchain",
    "transformers",
    "tokenizers",
    "huggingface-hub",
    "datasets",
    "colorama",
    "termcolor",
    "tabulate",
    "docker",
    "kubernetes",
    "ansible",
    "fabric",
    "invoke",
    "jsonschema",
    "simplejson",
    "orjson",
    "msgpack",
    "tomli",
    "tomlkit",
    "python-dotenv",
    "marshmallow",
    "arrow",
    "pendulum",
    "networkx",
    "sympy",
    "nltk",
    "spacy",
    "gensim",
    "xgboost",
    "lightgbm",
    "catboost",
    "plotly",
    "streamlit",
    "gradio",
    "jupyter",
    "notebook",
    "ipython",
    "ipykernel",
    "tornado",
    "twisted",
    "gevent",
    "greenlet",
    "eventlet",
    "websocket-client",
    "websockets",
    "pyserial",
    "psutil",
    "filelock",
    "platformdirs",
    "distlib",
    "pyarrow",
    "polars",
    "numba",
    "statsmodels",
    "openpyxl",
    "xlsxwriter",
    "reportlab",
    "pypdf",
    "pypdf2",
    "markdown",
    "mistune",
    "pygments",
    "sphinx",
    "docutils",
    "babel",
    "faker",
    "factory-boy",
    "responses",
    "freezegun",
    "hypothesis",
    "decorator",
    "deprecated",
    "tenacity",
    "backoff",
    "cachetools",
    "more-itertools",
    "pluggy",
    "iniconfig",
    "exceptiongroup",
    "importlib-metadata",
    "jmespath",
    "pyasn1",
    "loguru",
    "structlog",
    "sentry-sdk",
    "httpx",
    "httpcore",
    "anyio",
    "sniffio",
    "starlette",
    "ruff",
    "mypy",
    "six",
    "idna",
    "rich",
    "tqdm",
    "toml",
    "mock",
    "lxml",
];

const POPULAR_CRATES: &[&str] = &[
    "serde",
    "serde_json",
    "serde_derive",
    "serde_yaml",
    "serde_with",
    "tokio",
    "tokio-util",
    "tokio-stream",
    "tokio-tungstenite",
    "tungstenite",
    "regex",
    "clap",
    "anyhow",
    "thiserror",
    "env_logger",
    "tracing",
    "tracing-subscriber",
    "futures",
    "futures-util",
    "futures-core",
    "async-trait",
    "async-std",
    "async-stream",
    "reqwest",
    "hyper",
    "axum",
    "actix-web",
    "warp",
    "rocket",
    "tower",
    "tower-http",
    "bytes",
    "chrono",
    "lazy_static",
    "once_cell",
    "itertools",
    "rayon",
    "crossbeam",
    "parking_lot",
    "cfg-if",
    "bitflags",
    "quote",
    "proc-macro2",
    "base64",
    "rustls",
    "openssl",
    "native-tls",
    "percent-encoding",
    "bincode",
    "prost",
    "tonic",
    "diesel",
    "rusqlite",
    "mongodb",
    "tempfile",
    "walkdir",
    "directories",
    "indicatif",
    "colored",
    "termcolor",
    "crossterm",
    "ratatui",
    "structopt",
    "num-traits",
    "ndarray",
    "image",
    "flate2",
    "memchr",
    "smallvec",
    "indexmap",
    "hashbrown",
    "dashmap",
    "arc-swap",
    "socket2",
    "pin-project",
    "pin-project-lite",
    "semver",
    "wasm-bindgen",
    "web-sys",
    "getrandom",
    "criterion",
    "proptest",
    "quickcheck",
    "mockall",
    "assert_cmd",
    "predicates",
    "color-eyre",
    "miette",
    "schemars",
    "strum",
    "derive_more",
    "humantime",
    "sysinfo",
    "notify",
    "signal-hook",
    "ctrlc",
    "jsonwebtoken",
    "argon2",
    "bcrypt",
    "aes-gcm",
    "ed25519-dalek",
    "curve25519-dalek",
    "wiremock",
    "rust_decimal",
    "which",
    "shlex",
    "sqlx",
    "redis",
    "rand",
    "time",
    "uuid",
    "log",
    "syn",
    "http",
    "url",
    "toml",
    "sha2",
    "hex",
    "ring",
    "libc",
    "nom",
];

#[cfg(test)]
mod tests {
    use super::*;

    fn flags(manifest_type: ManifestType, manifest_content: &str) -> Vec<String> {
        audit(SupplyRequest {
            manifest_type,
            manifest_content: manifest_content.into(),
        })
        .unwrap()
        .flagged_scripts
    }

    #[test]
    fn flags_one_edit_typosquats() {
        for (kind, name, target) in [
            (ManifestType::Npm, "lodahs", "lodash"),
            (ManifestType::Npm, "crossenv", "cross-env"),
            (ManifestType::Npm, "electorn", "electron"),
            (ManifestType::Npm, "axois", "axios"),
            (ManifestType::Python, "reqeusts", "requests"),
            (ManifestType::Python, "python3-dateutil", "python-dateutil"),
            (ManifestType::Python, "djanga", "django"),
            (ManifestType::Cargo, "serde_jsom", "serde_json"),
            (ManifestType::Cargo, "rustdecimal", "rust_decimal"),
            (ManifestType::Cargo, "tokoi", "tokio"),
        ] {
            assert_eq!(typosquat(&kind, name), Some(target), "{name}");
        }
        let npm = flags(
            ManifestType::Npm,
            r#"{"dependencies":{"lodahs":"^4.17.21"}}"#,
        );
        assert_eq!(
            npm,
            ["dependencies/lodahs: possible typosquat of popular package `lodash`; confirm the name"]
        );
        let python = flags(ManifestType::Python, "# deps\nreqeusts==2.31.0\nflask>=3\n");
        assert_eq!(
            python,
            ["requirements.txt line 2: `reqeusts` is a possible typosquat of popular package `requests`; confirm the name"]
        );
        let cargo = flags(
            ManifestType::Cargo,
            "[dependencies]\njson = { package = \"serde_jsom\", version = \"1\" }\n",
        );
        assert_eq!(
            cargo,
            ["dependencies/json: `serde_jsom` is a possible typosquat of popular crate `serde_json`; confirm the name"]
        );
    }

    #[test]
    fn legitimate_look_alikes_and_short_names_are_not_flagged() {
        for (kind, name) in [
            (ManifestType::Npm, "preact"),
            (ManifestType::Npm, "tslint"),
            (ManifestType::Npm, "colors"),
            (ManifestType::Npm, "react-dom"),
            (ManifestType::Npm, "globs"),
            (ManifestType::Npm, "my-internal-tool"),
            (ManifestType::Python, "pyaml"),
            (ManifestType::Python, "psycopg"),
            (ManifestType::Python, "pymssql"),
            (ManifestType::Python, "pypdf"),
            (ManifestType::Python, "Jinja2"),
            (ManifestType::Python, "python_dateutil"),
            (ManifestType::Python, "typing.extensions"),
            (ManifestType::Cargo, "serde-json"),
            (ManifestType::Cargo, "tower_http"),
            (ManifestType::Cargo, "https"),
            (ManifestType::Cargo, "tokio-util"),
        ] {
            assert_eq!(typosquat(&kind, name), None, "{name}");
        }
        assert!(flags(
            ManifestType::Npm,
            r#"{"dependencies":{"react":"18","preact":"10","qs":"6"},"devDependencies":{"tslint":"6"}}"#
        )
        .is_empty());
        assert!(flags(ManifestType::Python, "requests==2.31\nnumpy>=1.26\npyaml\n").is_empty());
        assert!(flags(
            ManifestType::Cargo,
            "[dependencies]\nserde = \"1\"\ntokio = { version = \"1\" }\n[target.'cfg(unix)'.dependencies]\nlibc = \"0.2\"\n"
        )
        .is_empty());
    }

    #[test]
    fn edit_distance_rules() {
        assert!(one_edit_apart("lodash", "lodahs"));
        assert!(one_edit_apart("express", "expres"));
        assert!(one_edit_apart("express", "expresss"));
        assert!(one_edit_apart("chalk", "chalc"));
        assert!(!one_edit_apart("lodash", "lodash"));
        assert!(!one_edit_apart("lodash", "ldoahs"));
        assert!(!one_edit_apart("react", "redux"));
    }
}
