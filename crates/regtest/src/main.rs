//! Loopback-only live regtest stack. Use scripts/ziggura-regtest.py to own daemon lifetimes.
use ironwood_regtest::{benefactor, hybrid, node, publisher, transaction, wallet};
mod suite;

use anyhow::{Result, ensure};
use axum::Router;
use benefactor::Relay;
use node::Node;
use publisher::Publisher;
use tokio::net::TcpListener;
use wallet::Purse;

async fn serve(router: Router) -> Result<String> {
    let socket = TcpListener::bind("127.0.0.1:0").await?;
    let addr = socket.local_addr()?;
    tokio::spawn(async move {
        if let Err(e) = axum::serve(socket, router).await {
            eprintln!("HTTP server stopped: {e}");
        }
    });
    Ok(format!("http://{addr}"))
}

#[tokio::main]
async fn main() -> Result<()> {
    let args: Vec<_> = std::env::args().collect();
    ensure!(
        args.len() == 4 && matches!(args[1].as_str(), "suite" | "serve"),
        "usage: ironwood-regtest suite|serve PORT COOKIE_PATH"
    );
    let node = Node::connect(args[2].parse()?, args[3].as_ref()).await?;
    ensure!(
        node.tip().await? == node::ACTIVATION - 1,
        "expected fresh regtest prefix"
    );
    let funds = Purse::shield(&node, 1).await?;
    let mut relay = Relay::new(&node, funds)?;
    let mut pubs = Publisher::new(node.genesis)?;
    let url = serve(pubs.router().merge(relay.router(node.clone()))).await?;
    if args[1] == "suite" {
        return suite::run(&node, &url, &mut pubs, &mut relay).await;
    }
    node.mine(2).await?;
    pubs.sync(&node).await?;
    println!(
        "Live stack {url}  genesis {}  activation {}",
        hex::encode(node.genesis),
        node::ACTIVATION
    );
    println!("GET /registry/v1/map   GET /discovery/v1/map   GET /relay/v1/challenge?digest=<hex>");
    loop {
        if relay.flush(&node).await?.is_some() {
            node.mine(9).await?;
        }
        pubs.sync(&node).await?;
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    }
}
