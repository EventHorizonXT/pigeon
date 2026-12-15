use pigeon_relay::{serve, AppState, Config, Verifier};

fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let mut config = Config::default();
    let mut port: u16 = 7347;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--port" => {
                port = args
                    .next()
                    .and_then(|v| v.parse().ok())
                    .expect("--port 需要一个端口号");
            }
            "--data" => {
                config.data_dir = std::path::PathBuf::from(args.next().expect("--data 需要一个路径"));
            }
            "--name" => {
                config.server_name = args.next().expect("--name 需要一个名称");
            }
            "--help" | "-h" => {
                println!("密鸽中继 pigeon-relay — 自部署的端到端加密消息中继");
                println!("用法: pigeon-relay [--port 7347] [--data ./data] [--name \"我的中继\"]");
                std::process::exit(0);
            }
            other => {
                eprintln!("未知参数 {other}，--help 查看用法");
                std::process::exit(1);
            }
        }
    }

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");
    runtime.block_on(async move {
        let state = AppState::new(config.clone(), Verifier::Pgp).expect("初始化失败");
        let handle = serve(state, port).await.expect("启动失败");
        tracing::info!(
            "密鸽中继已启动: 名称={} 端口={} 数据目录={}",
            config.server_name,
            handle.port,
            config.data_dir.display()
        );
        tokio::signal::ctrl_c().await.ok();
    });
}
