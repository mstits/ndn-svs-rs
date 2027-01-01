//! Operator CLI. Private note bodies arrive on stdin, never on the command line.
use ndn_agent::Agent;
use serde::Serialize;
use std::{
    io::{BufRead, Read},
    path::Path,
};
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
    if let ("init" | "init-hardware", [name, root]) = (cmd.as_str(), rest) {
        return emit(Agent::init_with_protection(
            Path::new(home),
            name,
            root,
            cmd == "init-hardware",
        )?);
    }
    let agent = Agent::open(Path::new(home))?;
    match (cmd.as_str(), rest) {
        ("remember", [topic]) => {
            let mut body = String::new();
            std::io::stdin().take(3001).read_to_string(&mut body)?;
            emit(agent.remember(topic, &body)?)
        }
        ("upgrade" | "upgrade-hardware", [target]) => {
            emit(agent.upgrade(Path::new(target), cmd == "upgrade-hardware")?)
        }
        ("auth-init", []) => emit(agent.auth_init(None)?),
        ("auth-init", [ttl]) => emit(agent.auth_init(Some(ttl.parse()?))?),
        ("auth-status", []) => emit(agent.auth_status()?),
        ("auth-rotate", []) => emit(agent.rotate_auth()?),
        ("vault-status", []) => emit(agent.vault_status()?),
        ("vault-lock", []) => emit(agent.lock_vault()?),
        ("device-init", []) => emit(agent.enroll_device()?),
        ("device-pin", []) => emit(agent.device_pin()?),
        ("init-index", []) => emit(agent.init_index()?),
        ("index-terms", []) => emit(agent.index_terms(false)?),
        ("index-contribution-terms", []) => emit(agent.index_terms(true)?),
        ("index", []) => emit(agent.index_stats()?),
        ("federated", [task]) => emit(agent.federated(task).await?),
        ("contributions", [task]) => emit(agent.contributions(task)?),
        ("uncontribute", [id]) => Ok(agent.uncontribute(id)?),
        ("archive" | "contribute", []) => {
            let share = cmd == "contribute";
            let mut input = std::io::stdin().lock();
            let mut batch = Vec::new();
            let mut added = 0;
            let mut line = Vec::new();
            loop {
                line.clear();
                let size = input.by_ref().take(32769).read_until(b'\n', &mut line)?;
                if size > 32768 {
                    return Err("entry too large".into());
                }
                if size > 0 {
                    batch.push(serde_json::from_slice(&line)?);
                }
                if batch.len() == 8192 || size == 0 && !batch.is_empty() {
                    added += if share {
                        agent.contribute(&batch)?
                    } else {
                        agent.archive(&batch)?
                    };
                    batch.clear();
                }
                if size == 0 {
                    break;
                }
            }
            emit(
                serde_json::json!({"added":added,"index": if share {agent.contribution_stats()?} else {agent.index_stats()?}}),
            )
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
        ("export-review", [job, ttl]) => emit(agent.export_review(job, ttl.parse()?)?),
        ("import-review", []) => {
            let mut raw = Vec::new();
            std::io::stdin().take(131073).read_to_end(&mut raw)?;
            emit(agent.import_review(&raw)?)
        }
        ("proof", [job]) => emit(agent.proof(job)?),
        ("result-count", []) => emit(agent.result_count()?),
        ("reputation", [worker]) => emit(agent.reputation(worker)?),
        ("find", [skill]) => emit(agent.find(skill).await?),
        ("scout", [skill, interval]) => {
            let seconds: u64 = interval.parse()?;
            if !(5..=3600).contains(&seconds) {
                return Err("expected 5 to 3600 seconds".into());
            }
            let mut previous = None;
            loop {
                let found = Agent::open(Path::new(home))?.find(skill).await?;
                let mut key = serde_json::to_value(&found)?;
                for row in key["services"].as_array_mut().ok_or("invalid discovery")? {
                    row.as_object_mut()
                        .ok_or("invalid service")?
                        .remove("checked_at");
                }
                if previous.as_ref() != Some(&key) {
                    emit(found)?;
                    previous = Some(key);
                }
                tokio::time::sleep(std::time::Duration::from_secs(seconds)).await;
            }
        }
        ("discover", []) => emit(agent.discover().await?),
        ("acquire", [owner, id]) => emit(agent.acquire(owner, id).await?),
        ("delegate", [owner, skill, id, job]) => emit(agent.delegate(owner, skill, id, job).await?),
        _ => Err("unknown command or wrong argument count".into()),
    }
}
