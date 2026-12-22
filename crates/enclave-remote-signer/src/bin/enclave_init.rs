//! The enclave's entrypoint: provide what an enclave lacks, then run the vault.
//!
//! An enclave has no network and no disk, only vsock to its parent. This brings the
//! loopback interface up, fetches the boot secrets and the agents from the parent, bridges
//! the transport relay and KMS to the parent, then runs the given program and exits with
//! it. Meanwhile, it keeps the program's agents in step with the parent's.
//!
//! When the image lists Web Bot Auth keys, it also brings the parent's requests to the
//! vault's socket, and hands the parent the public keys the vault wrote.
//!
//! Usage (the image's ENTRYPOINT): enclave-init /enclave-signerd

use std::net::{Shutdown, TcpStream};
use std::{fs, io, thread};

use anyhow::{Result, bail};
use zeroize::Zeroizing;

#[cfg(target_os = "linux")]
fn main() -> anyhow::Result<()> {
    enclave::main()
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("enclave-init runs inside a Linux enclave only");
    std::process::exit(1);
}

/// What the parent may hand the vault at boot: its root of trust's secrets, and nothing
/// else. Any other variable would let the parent reconfigure a measured image.
/// Must match enclave/parent.sh.
const BOOT_ENV: [&str; 4] = [
    "BUNKER_PASSPHRASE",
    "AWS_ACCESS_KEY_ID",
    "AWS_SECRET_ACCESS_KEY",
    "AWS_SESSION_TOKEN",
];

/// `NAME=value` lines, each NAME in `BOOT_ENV`.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn parse_boot_env(raw: &str) -> Result<Vec<(&'static str, Zeroizing<String>)>> {
    let mut env = Vec::new();
    for line in raw.lines().filter(|l| !l.is_empty()) {
        let Some((name, value)) = line.split_once('=') else {
            bail!("the parent sent a line that is not NAME=value");
        };
        let Some(name) = BOOT_ENV.into_iter().find(|n| *n == name) else {
            bail!("the parent may not set {name}");
        };
        env.push((name, Zeroizing::new(value.to_string())));
    }
    if env.is_empty() {
        bail!("the parent sent no boot secret");
    }
    Ok(env)
}

/// A connection a bridge copies both ways at once: it needs two handles on it, and a way
/// to tell the other end that nothing more will come.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
trait Duplex: io::Read + io::Write + Send + Sized + 'static {
    fn second_handle(&self) -> io::Result<Self>;
    fn end_writing(&self) -> io::Result<()>;
}

impl Duplex for TcpStream {
    fn second_handle(&self) -> io::Result<Self> {
        self.try_clone()
    }

    fn end_writing(&self) -> io::Result<()> {
        self.shutdown(Shutdown::Write)
    }
}

/// Carry each connection of `incoming` to a connection of its own made by `connect`.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn bridge<C: Duplex, U: Duplex>(
    incoming: impl Iterator<Item = io::Result<C>>,
    connect: impl Fn() -> io::Result<U> + Clone + Send + 'static,
) {
    for client in incoming.flatten() {
        let connect = connect.clone();
        thread::spawn(move || {
            if let Err(e) = connect().and_then(|upstream| splice(client, upstream)) {
                eprintln!("bridge: {e}");
            }
        });
    }
}

/// Copy both ways until each side closes.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn splice<C: Duplex, U: Duplex>(client: C, upstream: U) -> io::Result<()> {
    let (mut from_client, mut to_upstream) = (client.second_handle()?, upstream.second_handle()?);
    let up = thread::spawn(move || {
        let _ = io::copy(&mut from_client, &mut to_upstream);
        let _ = to_upstream.end_writing();
    });
    let (mut from_upstream, mut to_client) = (upstream, client);
    let _ = io::copy(&mut from_upstream, &mut to_client);
    let _ = to_client.end_writing();
    let _ = up.join();
    Ok(())
}

/// Hand the parent the public keys the vault wrote at `path`, when they are not the ones
/// it already has. True if `send` was given them.
#[cfg(feature = "httpsig")]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn sync_directory(
    path: &str,
    sent: &mut Vec<u8>,
    send: impl FnOnce(&[u8]) -> io::Result<()>,
) -> io::Result<bool> {
    let keys = match fs::read(path) {
        Ok(keys) => keys,
        // Not written yet: the vault is still opening its keys.
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e),
    };
    if keys == *sent {
        return Ok(false);
    }
    // Remembered only once the parent has them: a parent that is away gets them later.
    send(&keys)?;
    *sent = keys;
    Ok(true)
}

/// What the vault gets when the parent serves no list: no agent at all.
const NO_AGENTS: &[u8] = br#"{ "agents": [] }"#;

/// Make the vault's copy match what the parent served, or hold no agent when it served
/// nothing: an outage never keeps a revoked agent alive. True if the copy changed.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn sync_agents(served: io::Result<Vec<u8>>, path: &str, current: &mut Vec<u8>) -> io::Result<bool> {
    let agents = served.unwrap_or_else(|e| {
        if current.as_slice() != NO_AGENTS {
            eprintln!("agents: the parent serves none ({e}), every agent is revoked");
        }
        NO_AGENTS.to_vec()
    });
    if agents == *current {
        return Ok(false);
    }
    // Renamed into place: the vault never reads a half-written list.
    let tmp = format!("{path}.new");
    fs::write(&tmp, &agents)?;
    fs::rename(&tmp, path)?;
    *current = agents;
    Ok(true)
}

#[cfg(target_os = "linux")]
mod enclave {
    use std::fs;
    use std::io::{self, Read};
    use std::net::{Shutdown, TcpListener};
    use std::process::Command;
    use std::thread;
    use std::time::Duration;

    use anyhow::{Context, Result};
    use enclave_remote_signer::access::agents_path;
    use vsock::{VsockAddr, VsockStream};
    use zeroize::Zeroizing;

    use super::{Duplex, bridge, sync_agents};

    /// The parent instance, as seen from any Nitro enclave.
    const PARENT_CID: u32 = 3;
    /// Must match enclave/parent.sh.
    const BOOT_ENV_PORT: u32 = 7000;
    const AGENTS_PORT: u32 = 7002;
    /// The relay's TCP port inside the enclave, and the vsock port to the parent.
    const RELAY_PORT: u16 = 7777;
    /// KMS, as the vault's SDK reaches it: https on 127.0.0.1 (see `kms_hosts`), then
    /// this vsock port to the parent.
    const KMS_TCP_PORT: u16 = 443;
    const KMS_PORT: u32 = 8000;
    /// A change on the parent reaches the vault within this, and the vault's public keys
    /// reach the parent within this.
    const AGENTS_POLL: Duration = Duration::from_secs(1);
    /// Web Bot Auth: the parent connects here to reach the vault's socket, and is sent
    /// the vault's public keys there. Must match enclave/parent.sh.
    #[cfg(feature = "httpsig")]
    const SIGN_PORT: u32 = 7003;
    #[cfg(feature = "httpsig")]
    const DIRECTORY_PORT: u32 = 7004;

    pub fn main() -> Result<()> {
        let mut args = std::env::args().skip(1);
        let program = args
            .next()
            .context("usage: enclave-init <program> [args...]")?;
        // Tests only: outside an enclave, the "parent" is the local CID (1).
        let parent = match std::env::var("ENCLAVE_PARENT_CID") {
            Ok(cid) => cid.parse().context("ENCLAVE_PARENT_CID")?,
            Err(_) => PARENT_CID,
        };

        loopback_up().context("cannot bring the loopback interface up")?;

        let boot_env = fetch_boot_env(parent)?;
        kms_hosts().context("cannot write /etc/hosts")?;

        let agents_addr = VsockAddr::new(parent, AGENTS_PORT);
        let agents_path = agents_path();
        let mut agents = Vec::new();
        sync_agents(fetch(&agents_addr), &agents_path, &mut agents)
            .with_context(|| format!("cannot write the agents to {agents_path}"))?;

        for (tcp, vsock) in [(RELAY_PORT, RELAY_PORT.into()), (KMS_TCP_PORT, KMS_PORT)] {
            let listener = TcpListener::bind(("127.0.0.1", tcp))
                .with_context(|| format!("cannot listen on 127.0.0.1:{tcp}"))?;
            let upstream = VsockAddr::new(parent, vsock);
            thread::spawn(move || {
                bridge(listener.incoming(), move || VsockStream::connect(&upstream))
            });
        }

        #[cfg(feature = "httpsig")]
        let mut directory = web_bot_auth::bridge(parent)?;

        // Inherited across exec: until the vault installs its handler, which it does before
        // reading the agents, a SIGHUP is ignored instead of killing it.
        // SAFETY: SIG_IGN runs no code.
        unsafe { libc::signal(libc::SIGHUP, libc::SIG_IGN) };
        let mut vault = Command::new(&program)
            .args(args)
            .envs(boot_env.iter().map(|(name, value)| (name, value.as_str())))
            .spawn()
            .with_context(|| format!("cannot run {program}"))?;
        // Wiped now: process::exit runs no destructor.
        drop(boot_env);

        let pid = vault.id() as libc::pid_t;
        thread::spawn(move || {
            loop {
                thread::sleep(AGENTS_POLL);
                match sync_agents(fetch(&agents_addr), &agents_path, &mut agents) {
                    // SAFETY: a signal to our own child; no memory is involved.
                    Ok(true) => unsafe {
                        libc::kill(pid, libc::SIGHUP);
                    },
                    Ok(false) => {}
                    Err(e) => eprintln!("agents: cannot write {agents_path}: {e}"),
                }
                #[cfg(feature = "httpsig")]
                if let Some(directory) = &mut directory {
                    directory.sync();
                }
            }
        });

        let status = vault.wait().context("cannot wait for the vault")?;
        std::process::exit(status.code().unwrap_or(1));
    }

    /// An enclave boots with `lo` down, so nothing could reach 127.0.0.1. Bringing it up is
    /// enough: the kernel assigns 127.0.0.1/8 to a loopback interface on its own.
    fn loopback_up() -> io::Result<()> {
        // SAFETY: two ioctls on a socket we own, with an `ifreq` we own and initialise.
        unsafe {
            let fd = libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0);
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            let mut req: libc::ifreq = std::mem::zeroed();
            for (dst, src) in req.ifr_name.iter_mut().zip(b"lo\0") {
                *dst = *src as libc::c_char;
            }
            let mut rc = libc::ioctl(fd, libc::SIOCGIFFLAGS as _, &mut req as *mut libc::ifreq);
            // Already up (a container, a second run): nothing to do, and no privilege needed.
            if rc == 0 && (req.ifr_ifru.ifru_flags & libc::IFF_UP as libc::c_short) == 0 {
                req.ifr_ifru.ifru_flags |= (libc::IFF_UP | libc::IFF_RUNNING) as libc::c_short;
                rc = libc::ioctl(fd, libc::SIOCSIFFLAGS as _, &req as *const libc::ifreq);
            }
            let err = io::Error::last_os_error();
            libc::close(fd);
            if rc == 0 { Ok(()) } else { Err(err) }
        }
    }

    /// Connect to the parent, read its `NAME=value` lines to EOF. The parent may not be
    /// listening yet when the enclave boots: retry for up to five minutes.
    fn fetch_boot_env(parent: u32) -> Result<Vec<(&'static str, Zeroizing<String>)>> {
        let addr = VsockAddr::new(parent, BOOT_ENV_PORT);
        let mut stream = None;
        for attempt in 0..600 {
            match VsockStream::connect(&addr) {
                Ok(s) => {
                    stream = Some(s);
                    break;
                }
                Err(_) if attempt == 0 => {
                    eprintln!("waiting for the boot secrets on vsock port {BOOT_ENV_PORT}");
                }
                Err(_) => {}
            }
            thread::sleep(Duration::from_millis(500));
        }
        let mut stream = stream.context("the parent never served the boot secrets")?;

        let mut raw = Zeroizing::new(String::new());
        stream
            .read_to_string(&mut raw)
            .context("cannot read the boot secrets")?;
        super::parse_boot_env(&raw)
    }

    /// The enclave has no DNS: KMS's name leads to the bridge on 127.0.0.1.
    fn kms_hosts() -> io::Result<()> {
        match std::env::var("AWS_REGION") {
            Ok(region) => fs::write(
                "/etc/hosts",
                format!("127.0.0.1 localhost kms.{region}.amazonaws.com\n"),
            ),
            Err(_) => Ok(()),
        }
    }

    /// The parent sends its whole list on every connection, then closes.
    fn fetch(addr: &VsockAddr) -> io::Result<Vec<u8>> {
        let mut stream = VsockStream::connect(addr)?;
        // A parent that never finishes serves no list.
        stream.set_read_timeout(Some(Duration::from_secs(5)))?;
        let mut agents = Vec::new();
        stream.read_to_end(&mut agents)?;
        Ok(agents)
    }

    /// Web Bot Auth across the enclave's wall, in both directions.
    #[cfg(feature = "httpsig")]
    mod web_bot_auth {
        use std::io::{self, Write};
        use std::os::unix::net::UnixStream;
        use std::thread;

        use anyhow::{Context, Result};
        use enclave_remote_signer::profiles::web_bot_auth::{directory, identities, server};
        use vsock::{VMADDR_CID_ANY, VsockAddr, VsockListener, VsockStream};

        use super::super::{Duplex, sync_directory};
        use super::{DIRECTORY_PORT, SIGN_PORT};

        /// The public keys on their way to the parent.
        pub struct Directory {
            path: String,
            parent: VsockAddr,
            sent: Vec<u8>,
            /// Whether the last attempt failed: an absent parent is reported once.
            failing: bool,
        }

        /// Nothing, unless the image lists keys for the profile. Then: every connection
        /// of the parent is carried to the vault's socket, where a request is worth
        /// nothing without an agent's token; and the public keys are to be sent.
        pub fn bridge(parent: u32) -> Result<Option<Directory>> {
            if identities::path().is_none() {
                return Ok(None);
            }
            let listener = VsockListener::bind(&VsockAddr::new(VMADDR_CID_ANY, SIGN_PORT))
                .with_context(|| format!("cannot listen on vsock port {SIGN_PORT}"))?;
            let socket = server::socket_path();
            thread::spawn(move || {
                super::super::bridge(listener.incoming(), move || UnixStream::connect(&socket))
            });

            Ok(Some(Directory {
                path: directory::path(),
                parent: VsockAddr::new(parent, DIRECTORY_PORT),
                sent: Vec::new(),
                failing: false,
            }))
        }

        impl Directory {
            pub fn sync(&mut self) {
                let parent = self.parent;
                let send = |keys: &[u8]| VsockStream::connect(&parent)?.write_all(keys);
                let outcome = sync_directory(&self.path, &mut self.sent, send);
                match &outcome {
                    Ok(true) => eprintln!("key directory: handed to the parent"),
                    Ok(false) => {}
                    Err(e) if !self.failing => {
                        eprintln!("key directory: not handed to the parent yet ({e})");
                    }
                    Err(_) => {}
                }
                self.failing = outcome.is_err();
            }
        }

        impl Duplex for UnixStream {
            fn second_handle(&self) -> io::Result<Self> {
                self.try_clone()
            }

            fn end_writing(&self) -> io::Result<()> {
                self.shutdown(std::net::Shutdown::Write)
            }
        }
    }

    impl Duplex for VsockStream {
        fn second_handle(&self) -> io::Result<Self> {
            self.try_clone()
        }

        fn end_writing(&self) -> io::Result<()> {
            self.shutdown(Shutdown::Write)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_parent_hands_over_secrets_and_nothing_else() {
        let env = parse_boot_env("BUNKER_PASSPHRASE= a=b \r\n\nAWS_ACCESS_KEY_ID=AKIA\n").unwrap();
        let env: Vec<_> = env.iter().map(|(n, v)| (*n, v.as_str())).collect();
        assert_eq!(
            env,
            [
                ("BUNKER_PASSPHRASE", " a=b "),
                ("AWS_ACCESS_KEY_ID", "AKIA")
            ]
        );

        for refused in [
            "RUST_LOG=nostr_connect=debug\n",
            "BUNKER_AGENTS=/tmp/agents.json\n",
            "a raw passphrase\n",
            "\n",
            "",
        ] {
            assert!(parse_boot_env(refused).is_err(), "{refused:?}");
        }
    }

    #[test]
    fn a_bridge_carries_a_request_and_its_answer() {
        use std::io::{Read, Write};
        use std::net::TcpListener;

        // What is bridged to: reads a request to its end, then answers.
        let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        thread::spawn(move || {
            for mut stream in upstream.incoming().flatten() {
                let mut request = String::new();
                stream.read_to_string(&mut request).unwrap();
                stream
                    .write_all(format!("answer to {request}").as_bytes())
                    .unwrap();
            }
        });

        let entrance = TcpListener::bind("127.0.0.1:0").unwrap();
        let entrance_addr = entrance.local_addr().unwrap();
        thread::spawn(move || {
            let accepted = std::iter::from_fn(move || Some(entrance.accept().map(|(s, _)| s)));
            bridge(accepted, move || TcpStream::connect(upstream_addr))
        });

        // Each connection gets an upstream connection of its own.
        for request in ["one", "two"] {
            let mut client = TcpStream::connect(entrance_addr).unwrap();
            client.write_all(request.as_bytes()).unwrap();
            client.end_writing().unwrap();
            let mut answer = String::new();
            client.read_to_string(&mut answer).unwrap();
            assert_eq!(answer, format!("answer to {request}"));
        }
    }

    #[cfg(feature = "httpsig")]
    #[test]
    fn the_public_keys_reach_the_parent_once_per_change() {
        let path = std::env::temp_dir().join(format!("d15-directory-{}.json", std::process::id()));
        let path = path.to_str().unwrap();
        let mut sent = Vec::new();
        let mut received = Vec::new();
        let away = |_: &[u8]| Err(io::ErrorKind::ConnectionRefused.into());

        // The vault has not written them yet.
        assert!(!sync_directory(path, &mut sent, away).unwrap());

        fs::write(path, "first keys").unwrap();
        // A parent that is away gets them at a later attempt.
        assert!(sync_directory(path, &mut sent, away).is_err());
        let mut receive = |keys: &[u8]| {
            received.push(keys.to_vec());
            Ok(())
        };
        assert!(sync_directory(path, &mut sent, &mut receive).unwrap());
        assert!(!sync_directory(path, &mut sent, &mut receive).unwrap());

        // The vault started again with other keys.
        fs::write(path, "second keys").unwrap();
        assert!(sync_directory(path, &mut sent, &mut receive).unwrap());
        assert_eq!(received, [b"first keys".to_vec(), b"second keys".to_vec()]);
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn the_agents_follow_the_parent_and_fail_closed() {
        let path = std::env::temp_dir().join(format!("d15-agents-{}.json", std::process::id()));
        let path = path.to_str().unwrap();
        let list = br#"{ "agents": ["a"] }"#.to_vec();
        let away = || Err(io::ErrorKind::ConnectionRefused.into());
        let mut current = Vec::new();

        assert!(sync_agents(Ok(list.clone()), path, &mut current).unwrap());
        assert_eq!(fs::read(path).unwrap(), list);
        assert!(!sync_agents(Ok(list.clone()), path, &mut current).unwrap());

        assert!(sync_agents(away(), path, &mut current).unwrap());
        assert_eq!(fs::read(path).unwrap(), NO_AGENTS);
        assert!(!sync_agents(away(), path, &mut current).unwrap());

        assert!(sync_agents(Ok(list.clone()), path, &mut current).unwrap());
        assert_eq!(fs::read(path).unwrap(), list);
        fs::remove_file(path).unwrap();
    }
}
