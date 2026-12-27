use std::path::{Path, PathBuf};
use std::sync::Arc;

use clap::{Parser, Subcommand};
use thrum_cli::api::{Client, JoinRequest};
use thrum_cli::chat::Chat;
use thrum_cli::saved::{self, Protection};
use thrum_cli::session::{self, Session};
use thrum_cli::ws::{Received, RecvOptions, recv};
use thrum_core::vault::Vault;

/// Thrum command line client.
#[derive(Parser)]
#[command(name = "thrum", version, about)]
struct Cli {
    /// Base URL of the Thrum server.
    #[arg(long, default_value = "http://127.0.0.1:8080")]
    server: String,
    /// Where to keep the logged-in session between commands.
    #[arg(long, default_value = "thrum-state.json")]
    state_file: PathBuf,
    /// Read this device's passphrase from a file (`-` for standard input)
    /// instead of asking for it.
    #[arg(long, value_name = "FILE")]
    passphrase_file: Option<PathBuf>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Create an account.
    Register {
        #[arg(long)]
        username: String,
        #[arg(long)]
        password: String,
    },
    /// Log in on this machine; each login is a new device.
    Login {
        #[arg(long)]
        username: String,
        #[arg(long)]
        password: String,
        /// A name for this device, shown in the device list.
        #[arg(long, default_value = "cli")]
        label: String,
        /// Ask for a new passphrase and encrypt what this device saves with
        /// it from the start.
        #[arg(long)]
        protect: bool,
        /// Read the new passphrase from a file (`-` for standard input).
        #[arg(long, value_name = "FILE", requires = "protect")]
        new_passphrase_file: Option<PathBuf>,
    },
    /// Encrypt what this device saves with a passphrase, or stop doing so.
    ///
    /// It covers the session, the keys, and the messages, but not files you
    /// save with `fetch` or `export`. Every later command asks for the
    /// passphrase. Nobody can recover a passphrase that is lost.
    Passphrase {
        #[command(subcommand)]
        action: PassphraseAction,
    },
    /// Create a conversation with the given members; you become its admin.
    Create {
        /// Comma-separated member usernames, e.g. alice,bob.
        #[arg(long = "members")]
        members: String,
        /// Optional group name.
        #[arg(long)]
        name: Option<String>,
    },
    /// Rename a conversation; admin only.
    Rename {
        #[arg(long)]
        conversation: String,
        #[arg(long)]
        name: String,
    },
    /// Send a text message to a conversation.
    Send {
        #[arg(long)]
        conversation: String,
        #[arg(long)]
        text: String,
        /// Quote an earlier message by its id.
        #[arg(long = "reply-to")]
        reply_to: Option<String>,
    },
    /// Edit a message you sent.
    Edit {
        #[arg(long)]
        message: String,
        #[arg(long)]
        text: String,
    },
    /// Delete a message you sent.
    Delete {
        #[arg(long)]
        message: String,
    },
    /// Send a file as an encrypted attachment to a conversation.
    Attach {
        #[arg(long)]
        conversation: String,
        /// Path of the file to send.
        #[arg(long)]
        file: PathBuf,
    },
    /// Save the attachment of a received message to a file.
    Fetch {
        #[arg(long)]
        message: String,
        /// Where to save it; defaults to the attachment's name in this
        /// device's attachments directory.
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Tell the group you have read everything so far.
    Read {
        #[arg(long)]
        conversation: String,
    },
    /// Receive messages live until quiet or one is delivered.
    Recv {
        /// Stop after the first message is delivered.
        #[arg(long)]
        once: bool,
        /// Give up after this many seconds without a message.
        #[arg(long, default_value_t = 30)]
        timeout: u64,
    },
    /// Add members to a conversation; admin only.
    Add {
        #[arg(long)]
        conversation: String,
        /// Comma-separated member usernames to add.
        #[arg(long = "members")]
        members: String,
    },
    /// Remove a member from a conversation; admin only.
    Remove {
        #[arg(long)]
        conversation: String,
        #[arg(long)]
        member: String,
    },
    /// Make another member the admin of a conversation; admin only.
    ///
    /// You stay a member, and only the new admin can give the role back.
    /// Invite links stop working, and people who have not answered a request
    /// to join are no longer asked.
    MakeAdmin {
        #[arg(long)]
        conversation: String,
        #[arg(long)]
        member: String,
    },
    /// Start a conversation's encryption over, for when no device is left that
    /// could let the others back in; admin only. Remove anyone who should not
    /// be in it first.
    Restart {
        #[arg(long)]
        conversation: String,
    },
    /// Mint an invite link for a conversation; admin only.
    Invite {
        #[arg(long)]
        conversation: String,
    },
    /// Revoke an invite link; admin only.
    Revoke {
        #[arg(long)]
        conversation: String,
        #[arg(long)]
        token: String,
    },
    /// Join a conversation with an invite link.
    Join {
        #[arg(long)]
        token: String,
    },
    /// List the requests to join a conversation that wait for your answer.
    Requests,
    /// Accept a request to join a conversation.
    Accept {
        #[arg(long)]
        conversation: String,
    },
    /// Decline a request to join a conversation. Nobody is told. Use `block`
    /// to stop someone from asking again.
    Decline {
        #[arg(long)]
        conversation: String,
    },
    /// Block a user: no new shared conversations with them.
    Block {
        #[arg(long)]
        user: String,
    },
    /// Unblock a user.
    Unblock {
        #[arg(long)]
        user: String,
    },
    /// List the users you block.
    Blocks,
    /// Join trusted devices to all groups, drop revoked ones, and top up key packages.
    Sync,
    /// Allow a device identity into this account's conversations.
    ///
    /// The identity is `username#device-id`, as shown by a pending line from
    /// `sync`. The device is added on the sync that follows.
    Trust {
        #[arg(long)]
        device: String,
    },
    /// Revoke one of your devices. It can no longer sign in. Other members
    /// drop it from conversations the next time they sync.
    RevokeDevice {
        #[arg(long)]
        device: String,
    },
    /// Show the stored session.
    Whoami,
    /// Download a JSON export of everything the server knows about you.
    Export {
        /// Where to write the JSON document; defaults to `thrum-export.json`.
        #[arg(long, default_value = "thrum-export.json")]
        out: PathBuf,
    },
    /// Permanently delete the account on this server; requires --yes.
    DeleteAccount {
        #[arg(long)]
        password: String,
        /// Skip the confirmation prompt.
        #[arg(long)]
        yes: bool,
    },
}

#[derive(Subcommand)]
enum PassphraseAction {
    /// Set a passphrase, or change the one there is.
    Set {
        /// Read the new passphrase from a file (`-` for standard input)
        /// instead of asking for it.
        #[arg(long, value_name = "FILE")]
        new_passphrase_file: Option<PathBuf>,
    },
    /// Remove the passphrase and save everything unencrypted.
    Remove,
}

/// The stored session, and the vault that everything else is saved with if
/// the device has a passphrase.
fn load_session(cli: &Cli, base: &str) -> Result<(Session, Protection), String> {
    let protection = saved::unlock(&cli.state_file, || match &cli.passphrase_file {
        Some(file) => read_passphrase(file),
        None => ask("Passphrase for this device: "),
    })?;
    let session = session::load_for_server(&cli.state_file, base, &protection)?;
    Ok((session, protection))
}

/// Open the device for a command that uses its keys or messages.
fn open_chat(cli: &Cli, base: &str, client: Client) -> Result<Chat, String> {
    let (session, protection) = load_session(cli, base)?;
    Chat::open_with(client, session, &cli.state_file, protection)
}

fn ask(prompt: &str) -> Result<String, String> {
    rpassword::prompt_password(prompt).map_err(|error| {
        format!("cannot ask for a passphrase here ({error}); give it with --passphrase-file")
    })
}

/// The first line of a file, or of standard input for `-`.
fn read_passphrase(file: &Path) -> Result<String, String> {
    let read = if file == Path::new("-") {
        std::io::read_to_string(std::io::stdin())
    } else {
        std::fs::read_to_string(file)
    };
    let text = read.map_err(|error| format!("cannot read {}: {error}", file.display()))?;
    Ok(text.lines().next().unwrap_or_default().to_string())
}

/// A vault for a new passphrase, read from a file or asked for twice.
fn new_vault(file: Option<&Path>) -> Result<Protection, String> {
    let passphrase = match file {
        Some(file) => read_passphrase(file)?,
        None => {
            let passphrase = ask("New passphrase for this device: ")?;
            if ask("The same passphrase again: ")? != passphrase {
                return Err("the two passphrases differ; nothing has changed".to_string());
            }
            passphrase
        }
    };
    let vault = Vault::create(&passphrase).map_err(|error| error.to_string())?;
    Ok(Some(Arc::new(vault)))
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    let base = match thrum_cli::normalize_base_url(&cli.server) {
        Ok(base) => base,
        Err(error) => {
            thrum_cli::errln!("error: {error}");
            std::process::exit(2);
        }
    };
    if let Err(error) = run(&cli, &base).await {
        thrum_cli::errln!("error: {error}");
        std::process::exit(1);
    }
}

async fn run(cli: &Cli, base: &str) -> Result<(), String> {
    let client = Client::new(base.to_string());
    match &cli.command {
        Command::Register { username, password } => {
            client.register(username, password).await?;
            thrum_cli::outln!("registered {username}");
        }
        Command::Login {
            username,
            password,
            label,
            protect,
            new_passphrase_file,
        } => {
            let protection = if *protect {
                new_vault(new_passphrase_file.as_deref())?
            } else {
                None
            };
            // Before the server makes a device for it.
            saved::check_free(&cli.state_file, &protection)?;
            let session = client.login(username, password, label).await?;
            session::save_with(&cli.state_file, &session, &protection)?;
            let chat =
                Chat::open_with(client.clone(), session.clone(), &cli.state_file, protection)?;
            chat.top_up_key_packages().await?;
            thrum_cli::outln!(
                "logged in {} (device {})",
                session.username,
                session.device_id
            );
        }
        Command::Passphrase { action } => {
            let (_, current) = load_session(cli, base)?;
            let new = match action {
                PassphraseAction::Set {
                    new_passphrase_file,
                } => new_vault(new_passphrase_file.as_deref())?,
                PassphraseAction::Remove if current.is_none() => {
                    return Err("this device has no passphrase".to_string());
                }
                PassphraseAction::Remove => None,
            };
            saved::change(&cli.state_file, &current, &new)?;
            thrum_cli::outln!(
                "{}",
                match (&current, &new) {
                    (_, None) => "passphrase removed; this device's files are not encrypted now",
                    (None, _) => "passphrase set; every command asks for it from now on",
                    _ => "passphrase changed",
                }
            );
        }
        Command::Create { members, name } => {
            let chat = open_chat(cli, base, client)?;
            let list = parse_member_list(members)?;
            let id = chat
                .create_conversation(&list, name.as_deref().unwrap_or(""))
                .await?;
            thrum_cli::outln!("conversation {id}");
        }
        Command::Rename { conversation, name } => {
            let chat = open_chat(cli, base, client)?;
            chat.rename(conversation, name).await?;
            thrum_cli::outln!("renamed {conversation}");
        }
        Command::Send {
            conversation,
            text,
            reply_to,
        } => {
            let chat = open_chat(cli, base, client)?;
            let id = match reply_to {
                Some(original) => chat.send_reply(conversation, original, text).await?,
                None => chat.send_text(conversation, text).await?,
            };
            thrum_cli::outln!("sent {id}");
            note_if_alone(&chat, conversation);
        }
        Command::Edit { message, text } => {
            let chat = open_chat(cli, base, client)?;
            let (conversation, entry) = chat
                .find_message(message)
                .ok_or_else(|| format!("message {message} is not in this device's store"))?;
            if entry.sender != chat.session.username {
                return Err(format!("message {message} is not yours to edit"));
            }
            chat.send_edit(&conversation, message, text).await?;
            thrum_cli::outln!("edited {message}");
        }
        Command::Delete { message } => {
            let chat = open_chat(cli, base, client)?;
            let (conversation, entry) = chat
                .find_message(message)
                .ok_or_else(|| format!("message {message} is not in this device's store"))?;
            if entry.sender != chat.session.username {
                return Err(format!("message {message} is not yours to delete"));
            }
            chat.send_delete(&conversation, message).await?;
            thrum_cli::outln!("deleted {message}");
        }
        Command::Attach { conversation, file } => {
            let chat = open_chat(cli, base, client)?;
            let id = chat.send_attachment(conversation, file).await?;
            thrum_cli::outln!("sent {id}");
            note_if_alone(&chat, conversation);
        }
        Command::Fetch { message, out } => {
            let chat = open_chat(cli, base, client)?;
            let path = chat.fetch_attachment(message, out.as_deref()).await?;
            thrum_cli::outln!("saved {}", path.display());
        }
        Command::Read { conversation } => {
            let chat = open_chat(cli, base, client)?;
            let count = chat.send_read(conversation).await?;
            thrum_cli::outln!("sent read receipts for {count} message(s)");
        }
        Command::Recv { once, timeout } => {
            let chat = open_chat(cli, base, client)?;
            // Show what is already queued, then pull in new devices and
            // redeemed invitations before listening, so fresh devices get
            // their welcomes promptly. The queue goes first: planning roster
            // changes before applying a commit already waiting would split
            // the group.
            // A message that came before a commit it needs is left queued
            // and stops the connection; connecting again takes the queue
            // in the server's order. A connection cut before the whole queue
            // was here is made again too.
            let mut shown = 0usize;
            let mut tries = 0;
            loop {
                let result = thrum_cli::ws::drain(
                    &chat.session,
                    async |conversation: &str, message_id: &str, sender: &str, payload: &[u8]| {
                        chat.interpret(conversation, message_id, sender, payload)
                            .await
                    },
                    |line| {
                        shown += 1;
                        thrum_cli::outln!("{line}");
                    },
                )
                .await;
                match result {
                    Err(error)
                        if (thrum_cli::chat::is_early(&error) || thrum_cli::ws::is_cut(&error))
                            && tries < thrum_cli::chat::EARLY_TRIES =>
                    {
                        tries += 1;
                    }
                    result => break result?,
                }
            }
            look_around(&chat).await;
            if *once && shown > 0 {
                return Ok(());
            }
            let started = std::time::Instant::now();
            loop {
                let result = recv(
                    &chat.session,
                    &RecvOptions {
                        once: *once,
                        timeout_secs: timeout.saturating_sub(started.elapsed().as_secs()),
                    },
                    async |conversation: &str, message_id: &str, sender: &str, payload: &[u8]| {
                        chat.interpret(conversation, message_id, sender, payload)
                            .await
                    },
                    |line| thrum_cli::outln!("{line}"),
                )
                .await;
                // Each message is left queued at most a few times before
                // it is dropped, so this ends.
                match result {
                    Err(error) if thrum_cli::chat::is_early(&error) => {}
                    Ok(Received::Changed) => look_around(&chat).await,
                    result => {
                        result?;
                        break;
                    }
                }
            }
        }
        Command::Add {
            conversation,
            members,
        } => {
            let chat = open_chat(cli, base, client)?;
            let list = parse_member_list(members)?;
            chat.add_members(conversation, &list).await?;
            thrum_cli::outln!("added {}", list.join(", "));
        }
        Command::Remove {
            conversation,
            member,
        } => {
            let chat = open_chat(cli, base, client)?;
            chat.remove_member(conversation, member).await?;
            thrum_cli::outln!("removed {member}");
        }
        Command::MakeAdmin {
            conversation,
            member,
        } => {
            let session = load_session(cli, base)?.0;
            client
                .hand_over(&session.token, conversation, member)
                .await?;
            thrum_cli::outln!("{member} is now the admin of {conversation}");
        }
        Command::Invite { conversation } => {
            let chat = open_chat(cli, base, client)?;
            let token = chat.create_invite(conversation).await?;
            thrum_cli::outln!("invite {token}");
        }
        Command::Revoke {
            conversation,
            token,
        } => {
            let chat = open_chat(cli, base, client)?;
            chat.revoke_invite(conversation, token).await?;
            thrum_cli::outln!("revoked");
        }
        Command::Join { token } => {
            let chat = open_chat(cli, base, client)?;
            let conversation = chat.join(token).await?;
            thrum_cli::outln!(
                "joined conversation {conversation} on the server; run `recv` to catch up"
            );
        }
        Command::Restart { conversation } => {
            let chat = open_chat(cli, base, client)?;
            let report = chat.restart(conversation).await?;
            thrum_cli::outln!("restarted {conversation}");
            report_lines(&report);
        }
        Command::Requests => {
            let session = load_session(cli, base)?.0;
            let requests = client.requests(&session.token).await?;
            if requests.is_empty() {
                thrum_cli::outln!("no requests");
            }
            for request in &requests {
                thrum_cli::outln!("{}", request_line(request));
            }
        }
        Command::Accept { conversation } => {
            let session = load_session(cli, base)?.0;
            client.accept_request(&session.token, conversation).await?;
            thrum_cli::outln!("accepted {conversation}; run `recv` to catch up");
        }
        Command::Decline { conversation } => {
            let session = load_session(cli, base)?.0;
            client.decline_request(&session.token, conversation).await?;
            thrum_cli::outln!("declined {conversation}");
        }
        Command::Block { user } => {
            let chat = open_chat(cli, base, client)?;
            chat.block(user).await?;
            thrum_cli::outln!("blocked {user}");
        }
        Command::Unblock { user } => {
            let chat = open_chat(cli, base, client)?;
            chat.unblock(user).await?;
            thrum_cli::outln!("unblocked {user}");
        }
        Command::Blocks => {
            let session = load_session(cli, base)?.0;
            for name in client.blocks(&session.token).await? {
                thrum_cli::outln!("{}", thrum_cli::display::clean(&name));
            }
        }
        Command::Sync => {
            let chat = open_chat(cli, base, client)?;
            let report = chat.sync().await?;
            report_lines(&report);
            thrum_cli::outln!("synced");
        }
        Command::Trust { device } => {
            let chat = open_chat(cli, base, client)?;
            chat.trust_device(device)?;
            let report = chat.sync().await?;
            report_lines(&report);
            thrum_cli::outln!("trusted {device}");
        }
        Command::RevokeDevice { device } => {
            let session = load_session(cli, base)?.0;
            client.revoke_device(&session.token, device).await?;
            thrum_cli::outln!("revoked {device}");
        }
        Command::Whoami => {
            let session = load_session(cli, base)?.0;
            thrum_cli::outln!(
                "{} on {} (device {})",
                session.username,
                session.server,
                session.device_id
            );
        }
        Command::Export { out } => {
            let session = load_session(cli, base)?.0;
            let document = client.export_account(&session.token).await?;
            let text = serde_json::to_string_pretty(&document).unwrap();
            thrum_core::mls::write_private_file(out, text.as_bytes())
                .map_err(|error| format!("write failed: {error}"))?;
            let msg_count = document["messages"]
                .as_array()
                .map(|a| a.len())
                .unwrap_or(0);
            thrum_cli::outln!(
                "exported {} ({} message(s)) → {}",
                document["account"]["username"],
                msg_count,
                out.display()
            );
        }
        Command::DeleteAccount { password, yes } => {
            if !yes {
                return Err("refusing to delete account; use --yes to confirm".to_string());
            }
            let session = load_session(cli, base)?.0;
            client.delete_account(&session.token, password).await?;
            // The token is dead; the keys, history and attachments go too.
            let removed = thrum_cli::chat::forget_device(&cli.state_file)?;
            thrum_cli::outln!("account {} deleted", session.username);
            for path in removed {
                thrum_cli::outln!("removed {}", path.display());
            }
        }
    }
    Ok(())
}

/// Let new devices and people into the groups, and say who asks to be let
/// in with this user. A failure is noted: receiving goes on without it.
async fn look_around(chat: &Chat) {
    if let Err(error) = chat.sync().await {
        thrum_cli::errln!("note: sync failed: {error}");
    }
    match chat.requests().await {
        Ok(requests) => {
            for request in &requests {
                thrum_cli::errln!("{}", request_line(request));
            }
        }
        Err(error) => thrum_cli::errln!("note: could not look for requests: {error}"),
    }
}

/// Say that a message just sent reached nobody else.
fn note_if_alone(chat: &Chat, conversation: &str) {
    if chat.is_alone(conversation) {
        thrum_cli::errln!(
            "note: nobody else has joined this conversation yet, and whoever joins later cannot read this"
        );
    }
}

/// A request to join a conversation, with what to run to answer it.
fn request_line(request: &JoinRequest) -> String {
    let JoinRequest {
        conversation_id: id,
        from,
        members,
    } = request;
    let people = if *members == 1 { "member" } else { "members" };
    thrum_cli::display::clean(&format!(
        "{from} asks you to join a conversation ({members} {people}): \
         `thrum accept --conversation {id}` or `thrum decline --conversation {id}`"
    ))
}

fn report_lines(report: &thrum_cli::chat::SyncReport) {
    for line in report
        .removed
        .iter()
        .chain(&report.added)
        .chain(&report.pending)
    {
        thrum_cli::errln!("{line}");
    }
}

/// Parse the comma-separated member list.
fn parse_member_list(members: &str) -> Result<Vec<String>, String> {
    let list: Vec<String> = members
        .split(',')
        .map(str::trim)
        .filter(|member| !member.is_empty())
        .map(str::to_string)
        .collect();
    if list.is_empty() {
        return Err("no members given".to_string());
    }
    Ok(list)
}
