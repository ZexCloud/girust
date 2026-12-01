use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::LazyLock;

use tempfile::TempDir;

pub struct TestServer {
    pub temp_dir: TempDir,
    pub base_url: String,
    pub admin_token: String,
    /// Port of the SSH git server, if it was started with one.
    pub ssh_port: Option<u16>,
    server_process: Option<Child>,
    /// What to run again for [`TestServer::start_again`].
    launch: Launch,
}

struct Launch {
    binary: std::path::PathBuf,
    args: Vec<String>,
    env: Vec<(String, String)>,
}

impl Launch {
    fn spawn(&self) -> Child {
        Command::new(&self.binary)
            .args(&self.args)
            .envs(self.env.iter().map(|(k, v)| (k.as_str(), v.as_str())))
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("start server")
    }
}

static BUILD_RELEASE: LazyLock<()> = LazyLock::new(|| {
    let build_status = Command::new("cargo")
        .args(["build", "--release"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .expect("build release binary");
    assert!(build_status.success(), "Failed to build release binary");
});

impl TestServer {
    pub async fn start() -> Self {
        Self::start_with_env(&[]).await
    }

    /// Starts a server with extra environment variables (e.g. git limits).
    pub async fn start_with_env(env: &[(&str, &str)]) -> Self {
        Self::start_with_options(env, false).await
    }

    /// Starts a server that also listens for SSH on a free port (`ssh_port`).
    pub async fn start_with_ssh() -> Self {
        Self::start_with_options(&[], true).await
    }

    /// Starts a server with both extra environment variables and extra `serve` arguments.
    pub async fn start_custom(env: &[(&str, &str)], extra_args: &[&str]) -> Self {
        Self::start_full(env, false, extra_args).await
    }

    /// Starts a server with extra command-line arguments for `serve` (e.g. `--trusted-proxy`).
    pub async fn start_with_args(extra_args: &[&str]) -> Self {
        Self::start_full(&[], false, extra_args).await
    }

    pub async fn start_with_options(env: &[(&str, &str)], ssh: bool) -> Self {
        Self::start_full(env, ssh, &[]).await
    }

    async fn start_full(env: &[(&str, &str)], ssh: bool, extra_args: &[&str]) -> Self {
        LazyLock::force(&BUILD_RELEASE);

        let temp_dir = TempDir::new().expect("create temp dir");
        let data_dir = temp_dir.path();
        let binary = Path::new(env!("CARGO_MANIFEST_DIR")).join("target/release/girust");

        let init_output = Command::new(&binary)
            .args(["admin", "init", "--data-dir"])
            .arg(data_dir)
            .arg("--non-interactive")
            .output()
            .expect("run init");
        assert!(
            init_output.status.success(),
            "Failed to initialize database"
        );

        let token_path = data_dir.join(".admin_token");
        let admin_token = std::fs::read_to_string(&token_path)
            .expect("read admin token")
            .trim()
            .to_string();

        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().expect("local addr").port();
        drop(listener);

        let base_url = format!("http://127.0.0.1:{}", port);
        let ssh_port = ssh.then(|| {
            let l = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
            let p = l.local_addr().expect("local addr").port();
            drop(l);
            p
        });

        // arguments may name the port the server is about to get, e.g. a public URL
        let extra_args: Vec<String> = extra_args
            .iter()
            .map(|a| a.replace("{PORT}", &port.to_string()))
            .collect();
        let mut args: Vec<String> = vec![
            "serve".into(),
            "--data-dir".into(),
            data_dir.display().to_string(),
        ];
        args.extend([
            "--host".into(),
            "127.0.0.1".into(),
            "--port".into(),
            port.to_string(),
        ]);
        if let Some(p) = ssh_port {
            args.extend(["--ssh-port".into(), p.to_string()]);
        }
        args.extend(extra_args);
        let launch = Launch {
            binary,
            args,
            env: env
                .iter()
                .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
                .collect(),
        };
        let server_process = launch.spawn();

        Self::wait_for_ready(&base_url).await;
        if let Some(p) = ssh_port {
            Self::wait_for_port(p).await;
        }

        Self {
            temp_dir,
            base_url,
            admin_token,
            ssh_port,
            server_process: Some(server_process),
            launch,
        }
    }

    async fn wait_for_port(port: u16) {
        for _ in 0..100 {
            if tokio::net::TcpStream::connect(("127.0.0.1", port))
                .await
                .is_ok()
            {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        panic!("SSH port {port} did not open");
    }

    async fn wait_for_ready(base_url: &str) {
        let client = reqwest::Client::new();
        for _ in 0..50 {
            if client
                .get(format!("{}/health", base_url))
                .send()
                .await
                .is_ok()
            {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        panic!("Server did not become ready");
    }

    /// Sends SIGTERM to the server process (unix only).
    pub fn send_sigterm(&self) {
        let pid = self.server_process.as_ref().expect("server running").id();
        let st = Command::new("kill")
            .args(["-TERM", &pid.to_string()])
            .status()
            .expect("run kill");
        assert!(st.success(), "kill -TERM failed");
    }

    /// Waits for the server process to exit on its own; `None` if it is still running at the timeout.
    pub async fn wait_for_exit(
        &mut self,
        timeout: std::time::Duration,
    ) -> Option<std::process::ExitStatus> {
        let deadline = std::time::Instant::now() + timeout;
        loop {
            let child = self.server_process.as_mut()?;
            if let Some(status) = child.try_wait().expect("try_wait") {
                self.server_process = None;
                return Some(status);
            }
            if std::time::Instant::now() >= deadline {
                return None;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
    }

    /// Stops the server process and waits for it to be gone (its data stays).
    pub fn stop(&mut self) {
        if let Some(mut p) = self.server_process.take() {
            let _ = p.kill();
            let _ = p.wait();
        }
    }

    /// Changes an environment variable for the next [`start_again`](Self::start_again).
    pub fn set_env(&mut self, key: &str, value: &str) {
        self.launch.env.retain(|(k, _)| k != key);
        self.launch.env.push((key.to_string(), value.to_string()));
    }

    /// Starts the server again on the same data directory and port, after [`stop`](Self::stop).
    pub async fn start_again(&mut self) {
        assert!(self.server_process.is_none(), "still running");
        self.server_process = Some(self.launch.spawn());
        Self::wait_for_ready(&self.base_url).await;
    }

    pub fn data_dir(&self) -> &Path {
        self.temp_dir.path()
    }
}

impl Drop for TestServer {
    fn drop(&mut self) {
        if let Some(mut process) = self.server_process.take() {
            let _ = process.kill();
            let _ = process.wait();
        }
    }
}
