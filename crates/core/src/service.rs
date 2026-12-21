//! Installing `hopdird` so the OS starts it for this user and restarts it
//! after a crash (README §5.1, ADR 0024).
//!
//! | OS | Mechanism | Starts | Restart after a crash |
//! |---|---|---|---|
//! | Linux | systemd user unit `hopdird.service` | at login (at boot with `loginctl enable-linger`) | `Restart=on-failure`, after 2 s |
//! | macOS | launchd agent `com.hopdir.hopdird` | at login | `KeepAlive` (not after a clean stop), throttled to 10 s |
//! | Windows | Task Scheduler task `\Hopdir\hopdird` | at logon | restart on failure, every minute, up to 999 times |
//!
//! All three run the daemon as the user, never as root or SYSTEM
//! (README §11, least privilege).

#[cfg(unix)]
use std::process::Command;
use std::{
    io,
    path::{Path, PathBuf},
};

/// What the service manager knows about `hopdird`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServiceState {
    /// Installed (definition file present / task registered).
    pub installed: bool,
    /// The service manager reports it running.
    pub running: bool,
    /// Where the definition lives, or the task name.
    pub location: String,
}

/// How to install.
#[derive(Clone, Debug, Default)]
pub struct InstallOptions {
    /// The `hopdird` executable (absolute).
    pub exe: PathBuf,
    /// `HOPDIR_HOME` to pass to the daemon, if not the default folder.
    pub home: Option<PathBuf>,
}

/// Installs and starts the service. Installing again replaces it.
pub fn install(opts: &InstallOptions) -> io::Result<ServiceState> {
    if !opts.exe.is_absolute() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the daemon executable path must be absolute",
        ));
    }
    os::install(opts)?;
    status()
}

/// Stops and removes the service. Not installed is not an error.
pub fn uninstall() -> io::Result<()> {
    os::uninstall()
}

/// The service's state.
pub fn status() -> io::Result<ServiceState> {
    os::status()
}

/// Restarts the service (after an update, ADR 0038).
pub fn restart() -> io::Result<()> {
    os::restart()
}

/// Runs a service-manager command (launchctl, systemctl) and returns its
/// output; fails with its stderr if it fails. Windows uses the Task
/// Scheduler's API instead (ADR 0057).
#[cfg(unix)]
fn run(cmd: &mut Command) -> io::Result<String> {
    let out = cmd.output().map_err(|e| {
        io::Error::new(e.kind(), format!("cannot run {:?}: {e}", cmd.get_program()))
    })?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    } else {
        Err(io::Error::other(format!(
            "{:?} failed: {}",
            cmd.get_program(),
            String::from_utf8_lossy(&out.stderr).trim()
        )))
    }
}

#[cfg(unix)]
fn env_dir(var: &str) -> io::Result<PathBuf> {
    std::env::var_os(var)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, format!("{var} is not set")))
}

#[cfg(unix)]
fn write(path: &Path, text: &str) -> io::Result<()> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    std::fs::write(path, text)
}

/// The systemd unit (Linux).
pub fn systemd_unit(opts: &InstallOptions) -> String {
    let quote = |p: &Path| format!("\"{}\"", p.display().to_string().replace('"', "\\\""));
    let env = opts
        .home
        .as_ref()
        .map(|h| format!("Environment={}={}\n", hopdir_ipc::paths::HOME_ENV, quote(h)))
        .unwrap_or_default();
    format!(
        "[Unit]\n\
         Description=Hopdir daemon (shares folders with your other devices)\n\
         After=network-online.target\n\
         Wants=network-online.target\n\
         \n\
         [Service]\n\
         ExecStart={} run\n\
         {env}\
         Restart=on-failure\n\
         RestartSec=2\n\
         \n\
         [Install]\n\
         WantedBy=default.target\n",
        quote(&opts.exe)
    )
}

/// The launchd agent (macOS).
pub fn launchd_plist(opts: &InstallOptions, log_dir: &Path) -> String {
    let esc = |s: &str| {
        s.replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
    };
    let env = opts
        .home
        .as_ref()
        .map(|h| {
            format!(
                "  <key>EnvironmentVariables</key>\n  <dict>\n    <key>{}</key>\n    <string>{}</string>\n  </dict>\n",
                hopdir_ipc::paths::HOME_ENV,
                esc(&h.display().to_string())
            )
        })
        .unwrap_or_default();
    let log = esc(&log_dir.join("launchd.log").display().to_string());
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>{label}</string>
  <key>ProgramArguments</key>
  <array>
    <string>{exe}</string>
    <string>run</string>
  </array>
{env}  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <dict>
    <key>SuccessfulExit</key>
    <false/>
  </dict>
  <key>ThrottleInterval</key>
  <integer>10</integer>
  <key>ProcessType</key>
  <string>Standard</string>
  <key>StandardErrorPath</key>
  <string>{log}</string>
</dict>
</plist>
"#,
        label = LAUNCHD_LABEL,
        exe = esc(&opts.exe.display().to_string()),
    )
}

/// launchd label.
pub const LAUNCHD_LABEL: &str = "com.hopdir.hopdird";

/// Task Scheduler task name (Windows).
pub const TASK_NAME: &str = r"\Hopdir\hopdird";

/// The Task Scheduler task (Windows): at logon of `user`, as that user,
/// restarted every minute after a failure, no time limit, no battery
/// conditions.
pub fn task_xml(opts: &InstallOptions, user: &str) -> String {
    let esc = |s: &str| {
        s.replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
            .replace('"', "&quot;")
    };
    // `HOPDIR_HOME` cannot be set per task; pass it on the command line.
    let args = match &opts.home {
        Some(h) => format!("run --home &quot;{}&quot;", esc(&h.display().to_string())),
        None => "run".to_owned(),
    };
    format!(
        r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>Hopdir daemon (shares folders with your other devices)</Description>
  </RegistrationInfo>
  <Triggers>
    <LogonTrigger>
      <Enabled>true</Enabled>
      <UserId>{user}</UserId>
    </LogonTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <UserId>{user}</UserId>
      <LogonType>InteractiveToken</LogonType>
      <RunLevel>LeastPrivilege</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>true</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <IdleSettings>
      <StopOnIdleEnd>false</StopOnIdleEnd>
      <RestartOnIdle>false</RestartOnIdle>
    </IdleSettings>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <Hidden>true</Hidden>
    <RunOnlyIfIdle>false</RunOnlyIfIdle>
    <WakeToRun>false</WakeToRun>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Priority>5</Priority>
    <RestartOnFailure>
      <Interval>PT1M</Interval>
      <Count>999</Count>
    </RestartOnFailure>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>{exe}</Command>
      <Arguments>{args}</Arguments>
    </Exec>
  </Actions>
</Task>
"#,
        user = esc(user),
        exe = esc(&opts.exe.display().to_string()),
    )
}

#[cfg(all(unix, not(target_os = "macos")))]
mod os {
    use super::{InstallOptions, ServiceState, env_dir, run, systemd_unit, write};
    use std::{io, path::PathBuf, process::Command};

    fn unit_file() -> io::Result<PathBuf> {
        let base =
            env_dir("XDG_CONFIG_HOME").or_else(|_| env_dir("HOME").map(|h| h.join(".config")))?;
        Ok(base.join("systemd").join("user").join("hopdird.service"))
    }

    fn systemctl(args: &[&str]) -> io::Result<String> {
        run(Command::new("systemctl").arg("--user").args(args))
    }

    pub fn install(opts: &InstallOptions) -> io::Result<()> {
        write(&unit_file()?, &systemd_unit(opts))?;
        systemctl(&["daemon-reload"])?;
        systemctl(&["enable", "hopdird.service"])?;
        systemctl(&["restart", "hopdird.service"])?;
        Ok(())
    }

    pub fn restart() -> io::Result<()> {
        systemctl(&["restart", "hopdird.service"]).map(|_| ())
    }

    pub fn uninstall() -> io::Result<()> {
        let file = unit_file()?;
        if file.exists() {
            let _ = systemctl(&["disable", "--now", "hopdird.service"]);
            std::fs::remove_file(&file)?;
            let _ = systemctl(&["daemon-reload"]);
        }
        Ok(())
    }

    pub fn status() -> io::Result<ServiceState> {
        let file = unit_file()?;
        let running =
            systemctl(&["is-active", "hopdird.service"]).is_ok_and(|s| s.trim() == "active");
        Ok(ServiceState {
            installed: file.exists(),
            running,
            location: file.display().to_string(),
        })
    }
}

#[cfg(target_os = "macos")]
mod os {
    use super::{InstallOptions, LAUNCHD_LABEL, ServiceState, env_dir, launchd_plist, run, write};
    use std::{io, path::PathBuf, process::Command};

    fn plist_file() -> io::Result<PathBuf> {
        Ok(env_dir("HOME")?
            .join("Library")
            .join("LaunchAgents")
            .join(format!("{LAUNCHD_LABEL}.plist")))
    }

    fn domain() -> io::Result<String> {
        let uid = run(Command::new("id").arg("-u"))?;
        Ok(format!("gui/{}", uid.trim()))
    }

    pub fn install(opts: &InstallOptions) -> io::Result<()> {
        let file = plist_file()?;
        let logs = hopdir_ipc::paths::log_dir()?;
        std::fs::create_dir_all(&logs)?;
        let domain = domain()?;
        let target = format!("{domain}/{LAUNCHD_LABEL}");
        // Replace a running instance. `bootout` returns before the old
        // instance is gone, and bootstrapping it again too early fails
        // with "Bootstrap failed: 5: Input/output error", so wait for it.
        if run(Command::new("launchctl").args(["bootout", &target])).is_ok() {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
            while run(Command::new("launchctl").args(["print", &target])).is_ok()
                && std::time::Instant::now() < deadline
            {
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
        }
        write(&file, &launchd_plist(opts, &logs))?;
        run(Command::new("launchctl").args(["enable", &target]))?;
        let mut attempt = 0;
        loop {
            match run(Command::new("launchctl")
                .args(["bootstrap", &domain])
                .arg(&file))
            {
                Ok(_) => return Ok(()),
                Err(_) if attempt < 10 => {
                    attempt += 1;
                    std::thread::sleep(std::time::Duration::from_millis(300));
                }
                Err(e) => return Err(e),
            }
        }
    }

    pub fn restart() -> io::Result<()> {
        run(Command::new("launchctl").args([
            "kickstart",
            "-k",
            &format!("{}/{LAUNCHD_LABEL}", domain()?),
        ]))
        .map(|_| ())
    }

    pub fn uninstall() -> io::Result<()> {
        let file = plist_file()?;
        let _ =
            run(Command::new("launchctl")
                .args(["bootout", &format!("{}/{LAUNCHD_LABEL}", domain()?)]));
        if file.exists() {
            std::fs::remove_file(&file)?;
        }
        Ok(())
    }

    pub fn status() -> io::Result<ServiceState> {
        let file = plist_file()?;
        let running =
            run(Command::new("launchctl")
                .args(["print", &format!("{}/{LAUNCHD_LABEL}", domain()?)]))
            .is_ok_and(|s| s.contains("state = running"));
        Ok(ServiceState {
            installed: file.exists(),
            running,
            location: file.display().to_string(),
        })
    }
}

/// Windows: a Task Scheduler task that starts the daemon at sign-in
/// (ADR 0024), made through the Task Scheduler's own API rather than by
/// running `schtasks.exe` (ADR 0057): a hidden program that runs schtasks
/// to add a logon task is what Defender's behavior model flags as
/// persistence malware.
#[cfg(windows)]
#[allow(unsafe_code)] // COM calls; each block says why it is sound.
mod os {
    use super::{InstallOptions, ServiceState, TASK_NAME, task_xml};
    use std::io;
    use windows::{
        Win32::System::{
            Com::{CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED, CoCreateInstance, CoInitializeEx},
            TaskScheduler::{
                IRegisteredTask, ITaskFolder, ITaskService, TASK_CREATE_OR_UPDATE,
                TASK_LOGON_INTERACTIVE_TOKEN, TASK_STATE_RUNNING, TaskScheduler,
            },
            Variant::VARIANT,
        },
        core::BSTR,
    };

    fn user() -> io::Result<String> {
        let name = std::env::var("USERNAME")
            .map_err(|_| io::Error::new(io::ErrorKind::NotFound, "USERNAME is not set"))?;
        Ok(match std::env::var("USERDOMAIN") {
            Ok(d) if !d.is_empty() => format!(r"{d}\{name}"),
            _ => name,
        })
    }

    fn err(what: &str, e: &windows::core::Error) -> io::Error {
        io::Error::other(format!("Task Scheduler: {what}: {}", e.message()))
    }

    /// The root task folder of this machine's Task Scheduler.
    fn root() -> io::Result<ITaskFolder> {
        // SAFETY: COM is set up for this thread (a second call, or another
        // mode set earlier, is fine and returns a code we can ignore); the
        // interfaces are used on this thread only and released on drop.
        unsafe {
            let _ = CoInitializeEx(None, COINIT_MULTITHREADED);
            let service: ITaskService =
                CoCreateInstance(&TaskScheduler, None, CLSCTX_INPROC_SERVER)
                    .map_err(|e| err("cannot start", &e))?;
            let none = VARIANT::default();
            service
                .Connect(&none, &none, &none, &none)
                .map_err(|e| err("cannot connect", &e))?;
            service
                .GetFolder(&BSTR::from("\\"))
                .map_err(|e| err("no root folder", &e))
        }
    }

    /// The task, if it exists.
    fn task() -> io::Result<Option<IRegisteredTask>> {
        let root = root()?;
        // SAFETY: a valid folder and BSTR; failure means "no such task".
        Ok(unsafe { root.GetTask(&BSTR::from(TASK_NAME)) }.ok())
    }

    fn stop(task: &IRegisteredTask) {
        // SAFETY: a valid task; stopping one that does not run is harmless.
        let _ = unsafe { task.Stop(0) };
    }

    fn start(task: &IRegisteredTask) -> io::Result<()> {
        // SAFETY: a valid task; an empty VARIANT means no parameters.
        unsafe { task.Run(&VARIANT::default()) }
            .map(|_| ())
            .map_err(|e| err("cannot start the task", &e))
    }

    pub fn install(opts: &InstallOptions) -> io::Result<()> {
        let xml = task_xml(opts, &user()?);
        let root = root()?;
        let none = VARIANT::default();
        // SAFETY: valid folder, BSTRs and empty VARIANTs; the XML names the
        // user and asks for their interactive token, so no password.
        let task = unsafe {
            root.RegisterTask(
                &BSTR::from(TASK_NAME),
                &BSTR::from(xml.as_str()),
                TASK_CREATE_OR_UPDATE.0,
                &none,
                &none,
                TASK_LOGON_INTERACTIVE_TOKEN,
                &none,
            )
        }
        .map_err(|e| err("cannot add the task", &e))?;
        stop(&task);
        start(&task)
    }

    pub fn restart() -> io::Result<()> {
        let task = task()?.ok_or_else(|| {
            io::Error::new(io::ErrorKind::NotFound, "the service is not installed")
        })?;
        stop(&task);
        start(&task)
    }

    pub fn uninstall() -> io::Result<()> {
        if let Some(task) = task()? {
            stop(&task);
            let root = root()?;
            // SAFETY: a valid folder and BSTR; flags must be 0.
            unsafe { root.DeleteTask(&BSTR::from(TASK_NAME), 0) }
                .map_err(|e| err("cannot remove the task", &e))?;
        }
        Ok(())
    }

    pub fn status() -> io::Result<ServiceState> {
        let task = task()?;
        // SAFETY: a valid task.
        let running = task
            .as_ref()
            .is_some_and(|t| unsafe { t.State() }.is_ok_and(|s| s == TASK_STATE_RUNNING));
        Ok(ServiceState {
            installed: task.is_some(),
            running,
            location: TASK_NAME.to_owned(),
        })
    }
}

#[cfg(not(any(unix, windows)))]
mod os {
    use super::{InstallOptions, ServiceState};
    use std::io;

    fn unsupported() -> io::Error {
        io::Error::new(
            io::ErrorKind::Unsupported,
            "no service manager on this platform",
        )
    }

    pub fn install(_: &InstallOptions) -> io::Result<()> {
        Err(unsupported())
    }

    pub fn uninstall() -> io::Result<()> {
        Err(unsupported())
    }

    pub fn restart() -> io::Result<()> {
        Err(unsupported())
    }

    pub fn status() -> io::Result<ServiceState> {
        Err(unsupported())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn opts() -> InstallOptions {
        InstallOptions {
            exe: PathBuf::from("/opt/hop dir/hopdird"),
            home: Some(PathBuf::from("/tmp/a&b")),
        }
    }

    #[test]
    fn systemd_unit_runs_the_daemon_and_restarts_it() {
        let u = systemd_unit(&opts());
        assert!(
            u.contains("ExecStart=\"/opt/hop dir/hopdird\" run\n"),
            "{u}"
        );
        assert!(u.contains("Restart=on-failure"));
        assert!(u.contains("Environment=HOPDIR_HOME=\"/tmp/a&b\""));
        assert!(u.contains("WantedBy=default.target"));
    }

    #[test]
    fn launchd_plist_escapes_and_keeps_alive() {
        let p = launchd_plist(&opts(), Path::new("/logs"));
        assert!(p.contains("<string>/opt/hop dir/hopdird</string>"));
        assert!(p.contains("<string>/tmp/a&amp;b</string>"));
        assert!(p.contains("<key>SuccessfulExit</key>\n    <false/>"));
        assert!(p.contains(LAUNCHD_LABEL));
        // `Background` throttles CPU and disk I/O: serving ran 3x slower
        // (ADR 0040).
        assert!(p.contains("<key>ProcessType</key>\n  <string>Standard</string>"));
    }

    #[test]
    fn task_xml_runs_as_the_user_and_restarts() {
        let t = task_xml(&opts(), r"PC\alice");
        assert!(t.contains(r"<UserId>PC\alice</UserId>"));
        assert!(t.contains("<RunLevel>LeastPrivilege</RunLevel>"));
        assert!(t.contains("<Count>999</Count>"));
        assert!(t.contains("<ExecutionTimeLimit>PT0S</ExecutionTimeLimit>"));
        // Normal priority; the default 7 lowers CPU and I/O priority (ADR 0040).
        assert!(t.contains("<Priority>5</Priority>"));
        assert!(t.contains("run --home &quot;/tmp/a&amp;b&quot;"));
        assert!(!t.contains("SYSTEM"));
    }

    #[test]
    fn relative_executables_are_refused() {
        let err = install(&InstallOptions {
            exe: PathBuf::from("hopdird"),
            home: None,
        })
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    }
}
