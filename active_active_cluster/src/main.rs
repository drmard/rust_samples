
use axum::{
    extract::{Path, State},
    http::StatusCode,
    response::IntoResponse,
    routing::{delete, get, post},
    Json, Router,
};
use rand::seq::SliceRandom;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::env;
use std::hash::{Hash, Hasher};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex;
use tokio::time::{sleep, Duration};

// --- CDRT and and Network Messages ---

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
struct CrdtValue {
    value: String,
    timestamp: u128,
    node_id: usize,
    is_tombstone: bool,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
enum Message {
    ClusterReplicate {
        key: String,
        crdt_val: CrdtValue,
    },
    MerkleRootRequest,
    MerkleRootResponse {
        root_hash: u64,
    },
    DeltaSyncRequest,
    DeltaSyncResponse {
        state: HashMap<String, CrdtValue>,
    },
    GossipMessage {
        node_id: usize,
        cluster_addr: SocketAddr,
        known_peers: HashSet<SocketAddr>,
    },
}

struct NodeState {
    node_id: usize,
    cluster_addr: SocketAddr, // Port for communication between nodes
    storage: BTreeMap<String, CrdtValue>,
    peers: HashSet<SocketAddr>,
}

impl NodeState {
    fn merge_value(&mut self, key: &str, incoming: CrdtValue) -> bool {
        if let Some(current) = self.storage.get(key) {
            if incoming.timestamp > current.timestamp
                || (incoming.timestamp == current.timestamp && incoming.node_id > current.node_id)
            {
                self.storage.insert(key.to_string(), incoming);
                true
            } else {
                false
            }
        } else {
            self.storage.insert(key.to_string(), incoming);
            true
        }
    }

    fn calculate_merkle_root(&self) -> u64 {
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        for (key, crdt) in &self.storage {
            key.hash(&mut hasher);
            crdt.value.hash(&mut hasher);
            crdt.timestamp.hash(&mut hasher);
            crdt.node_id.hash(&mut hasher);
            crdt.is_tombstone.hash(&mut hasher);
        }
        hasher.finish()
    }
}

type SharedState = Arc<Mutex<NodeState>>;

fn get_current_timestamp() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis()
}

// --- HTTP API (Axum Handlers) ---
#[derive(Deserialize)]
struct WritePayload {
    value: String,
}

async fn http_write(
    State(state): State<SharedState>,
    Path(key): Path<String>,
    Json(payload): Json<WritePayload>,
) -> impl IntoResponse {
    let crdt_val = CrdtValue {
        value: payload.value,
        timestamp: get_current_timestamp(),
        node_id: state.lock().await.node_id,
        is_tombstone: false,
    };

    let peers = {
        let mut lock = state.lock().await;
        lock.merge_value(&key, crdt_val.clone());
        lock.peers.clone()
    };

    replicate_to_peers(&peers, &key, crdt_val).await;
    (StatusCode::OK, "OK")
}

async fn http_read(
    State(state): State<SharedState>,
    Path(key): Path<String>,
) -> impl IntoResponse {
    let lock = state.lock().await;
    match lock.storage.get(&key) {
        Some(crdt) if !crdt.is_tombstone => {
            (StatusCode::OK, Json(serde_json::json!({ "value": crdt.value }))).into_response()
        }
        _ => (StatusCode::NOT_FOUND, "Key not found or deleted").into_response(),
    }
}

async fn http_delete(
    State(state): State<SharedState>,
    Path(key): Path<String>,
) -> impl IntoResponse {
    let crdt_tombstone = CrdtValue {
        value: String::new(),
        timestamp: get_current_timestamp(),
        node_id: state.lock().await.node_id,
        is_tombstone: true,
    };

    let peers = {
        let mut lock = state.lock().await;
        lock.merge_value(&key, crdt_tombstone.clone());
        lock.peers.clone()
    };

    replicate_to_peers(&peers, &key, crdt_tombstone).await;
    (StatusCode::OK, "Deleted")
}

// Auxiliary endpoint for checking node status
async fn http_status(State(state): State<SharedState>) -> impl IntoResponse {
    let lock = state.lock().await;
    let peers: Vec<String> = lock.peers.iter().map(|p| p.to_string()).collect();
    let keys: Vec<String> = lock.storage.iter().filter(|(_, c)| !c.is_tombstone).map(|(k, _)| k.clone()).collect();
    
    Json(serde_json::json!({
        "node_id": lock.node_id,
        "internal_cluster_addr": lock.cluster_addr.to_string(),
        "discovered_peers": peers,
        "active_keys": keys,
        "merkle_root": lock.calculate_merkle_root()
    }))
}

// --- Main Server Setup ---

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = env::args().collect();
    if args.len() < 4 {
        eprintln!("Usage: {} <node_id> <http_port> <cluster_port> [seed_cluster_addr]", args[0]);
        std::process::exit(1);
    }

    let node_id: usize = args[1].parse().expect("node_id must be a number");

    let http_addr: SocketAddr = format!("127.0.0.1:{}", args[2]).parse().unwrap();
    let cluster_addr: SocketAddr = format!("127.0.0.1:{}", args[3]).parse().unwrap();

    let mut initial_peers = HashSet::new();
    if args.len() == 5 {
        let seed_addr: SocketAddr = args[4].parse().expect("Invalid seed_cluster_addr format");
        initial_peers.insert(seed_addr);
    }

    let state = Arc::new(Mutex::new(NodeState {
        node_id,
        cluster_addr,
        storage: BTreeMap::new(),
        peers: initial_peers,
    }));

    // Launching a public HTTP API server (Axum)
    let app = Router::new()
        .route("/api/kv/:key", post(http_write))
        .route("/api/kv/:key", get(http_read))
        .route("/api/kv/:key", delete(http_delete))
        .route("/api/status", get(http_status))
        .with_state(Arc::clone(&state));

    let http_listener = TcpListener::bind(http_addr).await?;
    println!("[Node {}] Public HTTP API started at http://{}", node_id, http_addr);
    tokio::spawn(async move {
        axum::serve(http_listener, app).await.unwrap();
    });

    // Launching an internal TCP server for cluster synchronization
    let cluster_listener = TcpListener::bind(cluster_addr).await?;
    let state_clone = Arc::clone(&state);
    tokio::spawn(async move {
        while let Ok((stream, _)) = cluster_listener.accept().await {
            let current_state = Arc::clone(&state_clone);
            tokio::spawn(async move {
                let _ = handle_cluster_connection(stream, current_state).await;
            });
        }
    });

    // Gossip Discovery background stream (every 2 seconds)
    let state_gossip = Arc::clone(&state);
    tokio::spawn(async move {
        loop {
            sleep(Duration::from_secs(2)).await;
            let (target_peer, gossip_msg) = {
                let lock = state_gossip.lock().await;
                let peer_list: Vec<&SocketAddr> = lock.peers.iter().collect();
                if peer_list.is_empty() {
                    continue;
                }
                let chosen = **peer_list.choose(&mut rand::thread_rng()).unwrap();
                let msg = Message::GossipMessage {
                    node_id: lock.node_id,
                    cluster_addr: lock.cluster_addr,
                    known_peers: lock.peers.clone(),
                };
                (chosen, msg)
            };
            tokio::spawn(async move {
                let _ = send_msg_to_peer(target_peer, &gossip_msg).await;
            });
        }
    });

    // Merkle synchronization background stream (Anti-Entropy)
    let state_entropy = Arc::clone(&state);
    tokio::spawn(async move {
        loop {
            sleep(Duration::from_secs(5)).await;
            let current_peers = { state_entropy.lock().await.peers.clone() };
            for peer in current_peers {
                let current_state = Arc::clone(&state_entropy);
                tokio::spawn(async move {
                    let _ = run_merkle_anti_entropy(peer, current_state).await;
                });
            }
        }
    });

    tokio::signal::ctrl_c().await?;
    println!("[Node {}] Stopping the node", node_id);

    Ok(())
}

// --- Logic of inter-cluster TCP communication ---

async fn handle_cluster_connection(
    mut stream: TcpStream,
    state: SharedState,
) -> Result<(), Box<dyn std::error::Error>> {
    let (reader, mut writer) = stream.split();
    let mut buf_reader = BufReader::new(reader);
    let mut line = String::new();

    while buf_reader.read_line(&mut line).await? > 0 {
        let msg: Message = match serde_json::from_str(&line) {
            Ok(m) => m,
            Err(_) => {
                line.clear();
                continue;
            }
        };

        match msg {
            Message::ClusterReplicate { key, crdt_val } => {
                let mut lock = state.lock().await;
                if lock.merge_value(&key, crdt_val.clone()) {
                    println!("[Node {}] Replication accepted over TCP: {} = {} (Tombstone: {})", lock.node_id, key, crdt_val.value, crdt_val.is_tombstone);
                }
                break;
            }
            Message::GossipMessage { node_id: _, cluster_addr, known_peers } => {
                let mut lock = state.lock().await;
                let mut discovered_new = false;

                if cluster_addr != lock.cluster_addr && lock.peers.insert(cluster_addr) {
                    discovered_new = true;
                    println!("[Node {}] Gossip: Node {} discovered via direct connection", lock.node_id, cluster_addr);
                }

                for peer in known_peers {
                    if peer != lock.cluster_addr && lock.peers.insert(peer) {
                        discovered_new = true;
                        println!("[Node {}] Gossip: Node {} discovered via network map", lock.node_id, peer);
                    }
                }
                if discovered_new {
                    let reply = Message::GossipMessage {
                        node_id: lock.node_id,
                        cluster_addr: lock.cluster_addr,
                        known_peers: lock.peers.clone(),
                    };
                    let _ = send_msg_to_peer(cluster_addr, &reply).await;
                }
                break;
            }
            Message::MerkleRootRequest => {
                let root_hash = state.lock().await.calculate_merkle_root();
                let res = Message::MerkleRootResponse { root_hash };
                writer.write_all(&serde_json::to_vec(&res)?).await?;
                writer.write_all(b"\n").await?;
                break;
            }
            Message::DeltaSyncRequest => {
                let current_state: HashMap<String, CrdtValue> = state.lock().await.storage.clone().into_iter().collect();
                let res = Message::DeltaSyncResponse { state: current_state };
                writer.write_all(&serde_json::to_vec(&res)?).await?;
                writer.write_all(b"\n").await?;
                break;
            }
            Message::MerkleRootResponse { .. } | Message::DeltaSyncResponse { .. } => break,
        }
        line.clear();
    }

    Ok(())
}

async fn run_merkle_anti_entropy(addr: SocketAddr, state: SharedState) -> Result<(), Box> {
    let mut stream = TcpStream::connect(addr).await?;
    stream.write_all(&serde_json::to_vec(&Message::MerkleRootRequest)?).await?;
    stream.write_all(b"\n").await?;

    let (reader, _) = stream.split();
    let mut buf_reader = BufReader::new(reader);
    let mut line = String::new();

    if buf_reader.read_line(&mut line).await? > 0 {
        if let Ok(Message::MerkleRootResponse { root_hash: remote_root }) = serde_json::from_str(&line) {
            let local_root = state.lock().await.calculate_merkle_root();
            if local_root == remote_root {
                return Ok(());
            }

            let mut delta_stream = TcpStream::connect(addr).await?;
            delta_stream.write_all(&serde_json::to_vec(&Message::DeltaSyncRequest)?).await?;
            delta_stream.write_all(b"\n").await?;

            let (d_reader, _) = delta_stream.split();
            let mut d_buf_reader = BufReader::new(d_reader);
            let mut d_line = String::new();
            if d_buf_reader.read_line(&mut d_line).await? > 0 {
                if let Ok(Message::DeltaSyncResponse { state: remote_state }) = serde_json::from_str(&d_line) {
                    let mut lock = state.lock().await;
                    let mut merged_any = false;
                    for (key, incoming_val) in remote_state {
                        if lock.merge_value(&key, incoming_val) {
                            merged_any = true;
                        }
                    }
                    if merged_any {
                        println!("[Node {}] Merkle tree converged through synchronization with {}", lock.node_id, addr);
                    }
                }
            }
        }
    }
    Ok(())
}

async fn replicate_to_peers(peers: &HashSet, key: &str, crdt_val: CrdtValue) {
    for peer in peers {
        let peer_addr = *peer;
        let msg = Message::ClusterReplicate {
            key: key.to_string(),
            crdt_val: crdt_val.clone(),
        };
        tokio::spawn(async move {
            if let Ok(mut s) = TcpStream::connect(peer_addr).await {
                let _ = s.write_all(&serde_json::to_vec(&msg).unwrap()).await;
                let _ = s.write_all(b"\n").await;
            }
        });
    }
}

async fn send_msg_to_peer(addr: SocketAddr, msg: &Message) -> Result<(), Box> {
    let mut stream = TcpStream::connect(addr).await?;
    stream.write_all(&serde_json::to_vec(msg)?).await?;
    stream.write_all(b"\n").await?;

    Ok(())
}

