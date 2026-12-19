use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};

const SERVICE_TOKEN: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

#[test]
fn stdio_startup_requires_a_user_token() {
    let output = Command::new(env!("CARGO_BIN_EXE_huginn-mcp"))
        .env("HUGINN_MCP_TRANSPORT", "stdio")
        .env("HUGINN_MCP_SERVICE_TOKEN", SERVICE_TOKEN)
        .env("HUGINN_MCP_HUB_URL", "http://127.0.0.1:1")
        .env_remove("HUGINN_MCP_USER_TOKEN")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .expect("spawn huginn-mcp");
    assert!(
        !output.status.success(),
        "stdio must refuse to start without HUGINN_MCP_USER_TOKEN"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("HUGINN_MCP_USER_TOKEN"),
        "startup error must name the variable: {stderr}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stdio_forwards_the_user_token_as_on_behalf_of() {
    let server = wiremock::MockServer::start().await;
    wiremock::Mock::given(wiremock::matchers::method("GET"))
        .and(wiremock::matchers::path("/api/vms"))
        .and(wiremock::matchers::header(
            "X-MCP-On-Behalf-Of",
            "test-user-token",
        ))
        .and(wiremock::matchers::header(
            "X-MCP-Service-Token",
            SERVICE_TOKEN,
        ))
        .respond_with(
            wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!([
                {"id": "11111111-1111-1111-1111-111111111111", "name": "web-01", "state": "active"}
            ])),
        )
        .mount(&server)
        .await;

    let hub_url = server.uri();
    let line = tokio::task::spawn_blocking(move || {
        let mut child = Command::new(env!("CARGO_BIN_EXE_huginn-mcp"))
            .env("HUGINN_MCP_TRANSPORT", "stdio")
            .env("HUGINN_MCP_SERVICE_TOKEN", SERVICE_TOKEN)
            .env("HUGINN_MCP_HUB_URL", hub_url)
            .env("HUGINN_MCP_USER_TOKEN", "test-user-token")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn huginn-mcp");
        {
            let mut stdin = child.stdin.take().unwrap();
            writeln!(
                stdin,
                r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"list_vms","arguments":{{}}}}}}"#
            )
            .unwrap();
            stdin.flush().unwrap();
        }
        let mut reader = BufReader::new(child.stdout.take().unwrap());
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        let status = child.wait().unwrap();
        (line, status)
    })
    .await
    .unwrap();

    let (line, status) = line;
    assert!(
        status.success(),
        "stdio process must exit cleanly: {status}"
    );
    assert!(
        line.contains("web-01"),
        "the tool call must be forwarded with X-MCP-On-Behalf-Of: {line}"
    );
    let requests = server.received_requests().await.unwrap();
    assert!(requests.iter().any(|r| {
        r.headers
            .get("x-mcp-on-behalf-of")
            .map(|v| v == "test-user-token")
            .unwrap_or(false)
    }));
}
