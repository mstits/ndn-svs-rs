//! Operator CLI. Private note bodies arrive on stdin, never on the command line.
use ndn_agent::Agent;
use serde::Serialize;
use std::{io::Read, path::Path};
fn emit(value: impl Serialize) -> Result<(), Box<dyn std::error::Error>> {
    println!("{}", serde_json::to_string(&value)?);
    Ok(())
}
#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let [cmd, home, rest @ ..] = args.as_slice() else {
        return Err("usage: ndn-agent COMMAND DIRECTORY [ARGS]".into());
    };
    if let ("init", [name, root]) = (cmd.as_str(), rest) {
        return emit(Agent::init(Path::new(home), name, root)?);
    }
    let agent = Agent::open(Path::new(home))?;
    match (cmd.as_str(), rest) {
        ("remember", [topic]) => {
            let mut body = String::new();
            std::io::stdin().take(3001).read_to_string(&mut body)?;
            emit(agent.remember(topic, &body)?)
        }
        ("semantic", [dir]) => emit(agent.enable_semantic(Path::new(dir))?),
        ("prepare", [task]) => emit(agent.prepare(task)?),
        ("protect", []) => Ok(agent.protect()?),
        ("recipient", []) => emit(agent.recipient()?),
        ("share", [id, to, ttl]) => emit(agent.share(id, to, ttl.parse()?)?),
        ("unshare", [handle]) => Ok(agent.unshare(handle)?),
        ("receive", [from, handle]) => emit(agent.receive(from, handle).await?),
        ("read", [id]) => emit(agent.read(id)?),
        ("recall", [query]) => emit(agent.recall(query)?),
        ("context", [query]) => emit(agent.context(query).await?),
        ("publish", [id, seconds]) => emit(agent.publish(id, seconds.parse()?)?),
        ("forget", [id]) => Ok(agent.forget(id)?),
        ("withdraw", [id]) => Ok(agent.withdraw(id)?),
        ("serve", []) => Ok(agent.serve().await?),
        ("proof", [job]) => emit(agent.proof(job)?),
        ("result-count", []) => emit(agent.result_count()?),
        ("reputation", [worker]) => emit(agent.reputation(worker)?),
        ("discover", []) => emit(agent.discover().await?),
        ("acquire", [owner, id]) => emit(agent.acquire(owner, id).await?),
        ("delegate", [owner, skill, id, job]) => emit(agent.delegate(owner, skill, id, job).await?),
        _ => Err("unknown command or wrong argument count".into()),
    }
}
