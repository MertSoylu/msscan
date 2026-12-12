//! "Vibe-coded app" surface: a JS bundle with a Supabase client, a Firebase
//! config and leaked keys, plus local mocks of Supabase, Firebase and the
//! key providers' identity endpoints. msscan's tests point every provider at
//! these mocks; nothing leaves 127.0.0.1.

use axum::Router;
use axum::extract::Path;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};

pub const ANON_KEY: &str = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFzZSIsInJlZiI6Im1zc2NhbmxhYnByb2plY3RyZWYwIiwicm9sZSI6ImFub24iLCJpYXQiOjE3MDAwMDAwMDAsImV4cCI6MjAwMDAwMDAwMH0.bGFiLXNpZ25hdHVyZS1hbm9uLTAxMjM0NTY3ODk";
pub const SERVICE_KEY: &str = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFzZSIsInJlZiI6Im1zc2NhbmxhYnByb2plY3RyZWYwIiwicm9sZSI6InNlcnZpY2Vfcm9sZSIsImlhdCI6MTcwMDAwMDAwMCwiZXhwIjoyMDAwMDAwMDAwfQ.bGFiLXNpZ25hdHVyZS1zZXJ2aWNlX3JvbGUtMDEyMzQ1Njc4OQ";
/// Accepted by the GitHub mock.
pub const GITHUB_VALID: &str = "ghp_L4bV4l1dT0k3nQw9Er7Ty5Ui3Op1As8Df6Gh";
/// Rejected by the GitHub mock (revoked).
pub const GITHUB_REVOKED: &str = "ghp_R3v0k3dT0k3nZx8Cv6Bn4Mm2Kk9Jj7Hh5Gg3";
/// Also accepted by the GitHub mock; only present in the source map.
pub const GITHUB_CI: &str = "ghp_C1d3pl0yT0k3nWq8Ez6Rx4Tc2Yv9Ub7In5Om";
pub const AWS_KEY_ID: &str = "AKIALAB7Q2W9E4R6T8Y1";
pub const AWS_SECRET: &str = "q8Zp3mV9xL2nR7tW4yB6cD1fG5hJ0sA3eU8iO2uK";

/// Keys for the remaining providers, generated when the lab starts. They are
/// random per process, so the repository holds no provider-format key at
/// all: nothing for secret scanners to flag, and nothing that ever was a
/// credential. `valid` ones are accepted by the mocks, `revoked` ones are
/// rejected.
pub struct ProviderKeys {
    pub gitlab: String,
    pub stripe: String,
    pub openai: String,
    pub anthropic: String,
    pub slack: String,
    pub sendgrid: String,
    pub huggingface: String,
}

impl ProviderKeys {
    fn generate() -> Self {
        // No vowels and no `x`: a random key never spells a placeholder word
        // such as "example" or "xxxx" that msscan rightly ignores.
        const ALPHABET: &[u8] = b"BCDFGHJKLMNPQRSTVWZbcdfghjkmnpqrstvwz23456789";
        let r = |n: usize| -> String {
            (0..n)
                .map(|_| ALPHABET[fastrand::usize(..ALPHABET.len())] as char)
                .collect()
        };
        let digits = |n: usize| -> String { (0..n).map(|_| fastrand::char('1'..='9')).collect() };
        ProviderKeys {
            gitlab: format!("glpat-{}", r(20)),
            stripe: format!("sk_live_{}", r(32)),
            openai: format!("sk-proj-{}", r(100)),
            anthropic: format!("sk-ant-api03-{}", r(93)),
            slack: format!("xoxb-{}-{}", digits(12), r(24)),
            sendgrid: format!("SG.{}.{}", r(22), r(43)),
            huggingface: format!("hf_{}", r(34)),
        }
    }

    pub fn all(&self) -> [&str; 7] {
        [
            &self.gitlab,
            &self.stripe,
            &self.openai,
            &self.anthropic,
            &self.slack,
            &self.sendgrid,
            &self.huggingface,
        ]
    }

    /// A JS file that ships every key, the way a careless bundle would.
    fn bundle(&self) -> String {
        format!(
            "export const config = {{\n  gitlab: \"{}\",\n  stripe: \"{}\",\n  openai: \"{}\",\n  anthropic: \"{}\",\n  slack: \"{}\",\n  sendgrid: \"{}\",\n  huggingface: \"{}\",\n}};\n",
            self.gitlab,
            self.stripe,
            self.openai,
            self.anthropic,
            self.slack,
            self.sendgrid,
            self.huggingface
        )
    }
}

static VALID: std::sync::OnceLock<ProviderKeys> = std::sync::OnceLock::new();
static REVOKED: std::sync::OnceLock<ProviderKeys> = std::sync::OnceLock::new();

/// Keys the provider mocks accept (shipped by the vulnerable lab).
pub fn valid_keys() -> &'static ProviderKeys {
    VALID.get_or_init(ProviderKeys::generate)
}

/// Keys the provider mocks reject (shipped by the safe lab).
pub fn revoked_keys() -> &'static ProviderKeys {
    REVOKED.get_or_init(ProviderKeys::generate)
}

fn header(h: &HeaderMap, name: &str) -> String {
    h.get(name)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string()
}

fn unauthorized() -> Response {
    json(
        StatusCode::UNAUTHORIZED,
        r#"{"error":{"message":"invalid credentials"}}"#,
    )
}

fn host(h: &HeaderMap) -> String {
    h.get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("127.0.0.1")
        .to_string()
}

fn js(body: String) -> Response {
    ([(header::CONTENT_TYPE, "application/javascript")], body).into_response()
}

fn json(status: StatusCode, body: &str) -> Response {
    (
        status,
        [(header::CONTENT_TYPE, "application/json")],
        body.to_string(),
    )
        .into_response()
}

fn bearer(h: &HeaderMap) -> String {
    h.get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .unwrap_or("")
        .to_string()
}

fn apikey(h: &HeaderMap) -> String {
    h.get("apikey")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string()
}

const OPENAPI: &str = r#"{"swagger":"2.0","paths":{"/":{},"/profiles":{},"/posts":{},"/orders":{},"/rpc/get_stats":{}},"definitions":{"profiles":{},"posts":{},"orders":{}}}"#;

/// Routes of the vulnerable app.
pub fn vulnerable<S: Clone + Send + Sync + 'static>() -> Router<S> {
    Router::new()
        .route(
            "/assets/vendor.js",
            get(|| async {
                // Plus one key the provider rejects: it must not be reported.
                js(format!(
                    "{}const legacyStripe = \"{}\";\n",
                    valid_keys().bundle(),
                    revoked_keys().stripe
                ))
            }),
        )
        .route(
            "/assets/app.js",
            get(|h: HeaderMap| async move {
                let host = host(&h);
                js(format!(
                    r#"import {{ createClient }} from "@supabase/supabase-js";
import {{ initializeApp }} from "firebase/app";
export const supabase = createClient("http://{host}/supabase", "{ANON_KEY}");
export async function loadProfile() {{ return supabase.from("profiles").select("*"); }}
const firebaseConfig = {{ apiKey: "AIzaSyLab0Lab1Lab2Lab3Lab4Lab5Lab6Lab7Lab", authDomain: "msscan-lab.firebaseapp.com", databaseURL: "http://{host}/firebase-rtdb", projectId: "msscan-lab" }};
export const app = initializeApp(firebaseConfig);
const ordersRef = collection(db, "users");
// "Temporary" admin helpers someone forgot to remove:
const SUPABASE_SERVICE_KEY = "{SERVICE_KEY}";
const GITHUB_TOKEN = "{GITHUB_VALID}";
const s3 = {{ region: "eu-west-1", accessKeyId: "{AWS_KEY_ID}", secretAccessKey: "{AWS_SECRET}" }};
export const items = () => fetch("/api/items?category=books").then(r => r.json());
//# sourceMappingURL=app.js.map
"#
                ))
            }),
        )
        .route(
            "/assets/app.js.map",
            get(|| async {
                let src = format!("const CI_TOKEN = \"{GITHUB_CI}\";\nexport const ask = (q) => fetch('/api/items?q=' + q);\n");
                json(
                    StatusCode::OK,
                    &serde_json::json!({"version": 3, "sources": ["src/deploy.ts"], "sourcesContent": [src], "mappings": ""}).to_string(),
                )
            }),
        )
        .route("/api/items", get(|| async { json(StatusCode::OK, r#"[{"id":1,"name":"book"}]"#) }))
        // --- Supabase mock: RLS missing on profiles and posts ---
        .route(
            "/supabase/rest/v1/",
            get(|h: HeaderMap| async move {
                let k = apikey(&h);
                if k == ANON_KEY || k == SERVICE_KEY {
                    json(StatusCode::OK, OPENAPI)
                } else {
                    json(StatusCode::UNAUTHORIZED, r#"{"message":"Invalid API key"}"#)
                }
            }),
        )
        .route(
            "/supabase/rest/v1/{table}",
            get(|h: HeaderMap, Path(table): Path<String>| async move {
                if apikey(&h) != ANON_KEY && apikey(&h) != SERVICE_KEY {
                    return json(StatusCode::UNAUTHORIZED, r#"{"message":"Invalid API key"}"#);
                }
                match table.as_str() {
                    "profiles" => json(StatusCode::OK, r#"[{"id":1,"email":"alice@lab.test","full_name":"Alice"}]"#),
                    "posts" => json(StatusCode::OK, r#"[{"id":1,"title":"Hello world"}]"#),
                    "orders" => json(StatusCode::OK, "[]"),
                    _ => json(StatusCode::NOT_FOUND, r#"{"message":"relation does not exist"}"#),
                }
            }),
        )
        .route(
            "/supabase/auth/v1/admin/users",
            get(|h: HeaderMap| async move {
                if apikey(&h) == SERVICE_KEY && bearer(&h) == SERVICE_KEY {
                    json(StatusCode::OK, r#"{"users":[{"id":"u1","email":"alice@lab.test"}],"aud":"authenticated"}"#)
                } else {
                    json(StatusCode::UNAUTHORIZED, r#"{"msg":"not admin"}"#)
                }
            }),
        )
        // --- Firebase mock: open rules ---
        .route("/firebase-rtdb/.json", get(|| async { json(StatusCode::OK, r#"{"users":true,"chats":true}"#) }))
        .route(
            "/firestore/v1/projects/{project}/databases/{db}/documents/{collection}",
            get(|Path((_p, _d, c)): Path<(String, String, String)>| async move {
                if c == "users" {
                    json(
                        StatusCode::OK,
                        r#"{"documents":[{"name":"projects/msscan-lab/databases/(default)/documents/users/u1","fields":{"email":{"stringValue":"alice@lab.test"},"name":{"stringValue":"Alice"}}}]}"#,
                    )
                } else {
                    json(StatusCode::FORBIDDEN, r#"{"error":{"code":403,"status":"PERMISSION_DENIED"}}"#)
                }
            }),
        )
        .merge(providers())
}

/// Routes of the safe app: same client code shape, locked-down backends.
pub fn safe<S: Clone + Send + Sync + 'static>() -> Router<S> {
    Router::new()
        // Every key here was revoked: the providers reject all of them.
        .route("/assets/vendor.js", get(|| async { js(revoked_keys().bundle()) }))
        .route(
            "/assets/app.js",
            get(|h: HeaderMap| async move {
                let host = host(&h);
                js(format!(
                    r#"import {{ createClient }} from "@supabase/supabase-js";
export const supabase = createClient("http://{host}/supabase", "{ANON_KEY}");
export async function loadProfile() {{ return supabase.from("profiles").select("*"); }}
const firebaseConfig = {{ apiKey: "AIzaSyLab0Lab1Lab2Lab3Lab4Lab5Lab6Lab7Lab", authDomain: "msscan-lab.firebaseapp.com", databaseURL: "http://{host}/firebase-rtdb", projectId: "msscan-lab" }};
// Docs: put your key in STRIPE_KEY = "sk_live_YOUR_KEY_HERE_xxxxxxxxxxxx" on the server.
const OLD_TOKEN = "{GITHUB_REVOKED}"; // revoked
const placeholderAws = {{ accessKeyId: "AKIAIOSFODNN7EXAMPLE", secretAccessKey: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY" }};
"#
                ))
            }),
        )
        .route(
            "/supabase/rest/v1/",
            get(|h: HeaderMap| async move {
                if apikey(&h) == ANON_KEY {
                    json(StatusCode::OK, OPENAPI)
                } else {
                    json(StatusCode::UNAUTHORIZED, r#"{"message":"Invalid API key"}"#)
                }
            }),
        )
        // RLS on: every table returns an empty list to the anon role.
        .route("/supabase/rest/v1/{table}", get(|| async { json(StatusCode::OK, "[]") }))
        .route(
            "/supabase/auth/v1/admin/users",
            get(|| async { json(StatusCode::UNAUTHORIZED, r#"{"msg":"not admin"}"#) }),
        )
        .route(
            "/firebase-rtdb/.json",
            get(|| async { json(StatusCode::UNAUTHORIZED, r#"{"error":"Permission denied"}"#) }),
        )
        .route(
            "/firestore/v1/projects/{project}/databases/{db}/documents/{collection}",
            get(|| async { json(StatusCode::FORBIDDEN, r#"{"error":{"code":403,"status":"PERMISSION_DENIED"}}"#) }),
        )
        .merge(providers())
}

/// Identity endpoints of key providers (`/mock/<provider>/...`).
pub fn providers<S: Clone + Send + Sync + 'static>() -> Router<S> {
    Router::new()
        .route(
            "/mock/github/user",
            get(|h: HeaderMap| async move {
                let token = bearer(&h);
                if token == GITHUB_VALID {
                    json(StatusCode::OK, r#"{"login":"lab-bot","id":1}"#)
                } else if token == GITHUB_CI {
                    json(StatusCode::OK, r#"{"login":"lab-ci","id":2}"#)
                } else {
                    json(StatusCode::UNAUTHORIZED, r#"{"message":"Bad credentials"}"#)
                }
            }),
        )
        .route(
            "/mock/stripe/v1/account",
            get(|h: HeaderMap| async move {
                if bearer(&h) == valid_keys().stripe {
                    json(StatusCode::OK, r#"{"id":"acct_lab","object":"account"}"#)
                } else {
                    json(StatusCode::UNAUTHORIZED, r#"{"error":{"type":"invalid_request_error","message":"Invalid API Key provided"}}"#)
                }
            }),
        )
        .route(
            "/mock/gitlab/api/v4/personal_access_tokens/self",
            get(|h: HeaderMap| async move {
                if header(&h, "private-token") == valid_keys().gitlab {
                    json(StatusCode::OK, r#"{"name":"lab-ci","scopes":["read_api"],"active":true}"#)
                } else {
                    unauthorized()
                }
            }),
        )
        .route(
            "/mock/openai/v1/models",
            get(|h: HeaderMap| async move {
                if bearer(&h) == valid_keys().openai {
                    json(StatusCode::OK, r#"{"object":"list","data":[{"id":"gpt-lab"}]}"#)
                } else {
                    unauthorized()
                }
            }),
        )
        .route(
            "/mock/anthropic/v1/models",
            get(|h: HeaderMap| async move {
                if header(&h, "x-api-key") == valid_keys().anthropic && !header(&h, "anthropic-version").is_empty() {
                    json(StatusCode::OK, r#"{"data":[{"id":"claude-lab"}],"has_more":false}"#)
                } else {
                    unauthorized()
                }
            }),
        )
        .route(
            "/mock/slack/api/auth.test",
            post(|h: HeaderMap| async move {
                // Slack answers 200 either way and puts the verdict in `ok`.
                if bearer(&h) == valid_keys().slack {
                    json(StatusCode::OK, r#"{"ok":true,"team":"lab-team","user":"lab-bot"}"#)
                } else {
                    json(StatusCode::OK, r#"{"ok":false,"error":"invalid_auth"}"#)
                }
            }),
        )
        .route(
            "/mock/sendgrid/v3/scopes",
            get(|h: HeaderMap| async move {
                if bearer(&h) == valid_keys().sendgrid {
                    json(StatusCode::OK, r#"{"scopes":["mail.send"]}"#)
                } else {
                    unauthorized()
                }
            }),
        )
        .route(
            "/mock/huggingface/api/whoami-v2",
            get(|h: HeaderMap| async move {
                if bearer(&h) == valid_keys().huggingface {
                    json(StatusCode::OK, r#"{"name":"lab-hf","type":"user"}"#)
                } else {
                    unauthorized()
                }
            }),
        )
        .route(
            "/mock/sts/",
            post(|h: HeaderMap, body: String| async move {
                let auth = h.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()).unwrap_or("");
                let ok = auth.starts_with("AWS4-HMAC-SHA256 ")
                    && auth.contains(&format!("Credential={AWS_KEY_ID}/"))
                    && auth.contains("/us-east-1/sts/aws4_request")
                    && h.contains_key("x-amz-date")
                    && body.contains("Action=GetCallerIdentity");
                if ok {
                    (
                        StatusCode::OK,
                        [(header::CONTENT_TYPE, "text/xml")],
                        "<GetCallerIdentityResponse><GetCallerIdentityResult><Arn>arn:aws:iam::123456789012:user/lab-deployer</Arn><UserId>AIDALAB</UserId><Account>123456789012</Account></GetCallerIdentityResult></GetCallerIdentityResponse>",
                    )
                        .into_response()
                } else {
                    (StatusCode::FORBIDDEN, "<ErrorResponse><Error><Code>InvalidClientTokenId</Code></Error></ErrorResponse>").into_response()
                }
            }),
        )
}
