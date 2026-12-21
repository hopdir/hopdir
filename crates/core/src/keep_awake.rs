//! "Keep this computer awake while Hopdir is running" (README §11), off by
//! default.
//!
//! - Linux: a `systemd-inhibit … sleep infinity` child holds a sleep lock.
//! - macOS: a `caffeinate -i -w <pid>` child prevents idle sleep and ends
//!   with the daemon.
//! - Windows: `SetThreadExecutionState(ES_CONTINUOUS | ES_SYSTEM_REQUIRED)`
//!   on a thread that lives while the setting is on.
//!
//! The display may still turn off; only system sleep is prevented.

use std::io;

/// Holds the machine awake until dropped.
#[derive(Debug)]
pub struct KeepAwake {
    _inner: os::Hold,
}

impl KeepAwake {
    /// Starts preventing sleep.
    pub fn start() -> io::Result<Self> {
        Ok(Self {
            _inner: os::Hold::start()?,
        })
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
mod os {
    use std::{
        io,
        process::{Child, Command, Stdio},
    };

    #[derive(Debug)]
    pub struct Hold(Child);

    impl Hold {
        pub fn start() -> io::Result<Self> {
            #[cfg(target_os = "linux")]
            let mut cmd = {
                let mut c = Command::new("systemd-inhibit");
                c.args([
                    "--what=sleep:idle",
                    "--who=Hopdir",
                    "--why=Serving shared folders",
                    "--mode=block",
                    "sleep",
                    "infinity",
                ]);
                c
            };
            #[cfg(target_os = "macos")]
            let mut cmd = {
                let mut c = Command::new("caffeinate");
                c.args(["-i", "-w", &std::process::id().to_string()]);
                c
            };
            let child = cmd
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()?;
            Ok(Self(child))
        }
    }

    impl Drop for Hold {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}

#[cfg(windows)]
mod os {
    use std::{io, sync::mpsc, thread};

    /// The execution state belongs to a thread, so one thread holds it and
    /// clears it when told to stop.
    #[derive(Debug)]
    pub struct Hold {
        stop: Option<mpsc::Sender<()>>,
        thread: Option<thread::JoinHandle<()>>,
    }

    #[allow(unsafe_code)]
    fn set(flags: u32) -> u32 {
        // SAFETY: SetThreadExecutionState takes a flags value and has no
        // pointer arguments or other preconditions; it only changes this
        // thread's power request.
        unsafe { windows_sys::Win32::System::Power::SetThreadExecutionState(flags) }
    }

    impl Hold {
        pub fn start() -> io::Result<Self> {
            use windows_sys::Win32::System::Power::{ES_CONTINUOUS, ES_SYSTEM_REQUIRED};
            let (stop, wait) = mpsc::channel::<()>();
            let (ready_tx, ready) = mpsc::channel::<bool>();
            let thread = thread::Builder::new()
                .name("hopdir-keep-awake".into())
                .spawn(move || {
                    let ok = set(ES_CONTINUOUS | ES_SYSTEM_REQUIRED) != 0;
                    let _ = ready_tx.send(ok);
                    let _ = wait.recv();
                    set(ES_CONTINUOUS);
                })?;
            if ready.recv().unwrap_or(false) {
                Ok(Self {
                    stop: Some(stop),
                    thread: Some(thread),
                })
            } else {
                Err(io::Error::other("SetThreadExecutionState failed"))
            }
        }
    }

    impl Drop for Hold {
        fn drop(&mut self) {
            drop(self.stop.take());
            if let Some(t) = self.thread.take() {
                let _ = t.join();
            }
        }
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
mod os {
    use std::io;

    #[derive(Debug)]
    pub struct Hold;

    impl Hold {
        pub fn start() -> io::Result<Self> {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "keep-awake is not available on this platform",
            ))
        }
    }
}
