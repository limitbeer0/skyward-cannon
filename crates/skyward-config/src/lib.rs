use anyhow::{ensure, Context, Result};
use serde::Deserialize;
use std::collections::HashMap;
use std::path::Path;

/// Recovery ramdisk files Skyward reads, adds or changes, as archive paths
/// (they sit under `/` once the kernel unpacks the ramdisk).
pub mod ramdisk {
    /// The device configuration, copied from `devices/<codename>.toml`.
    pub const CONFIG: &str = "skyward/device.toml";
    /// The UI typeface.
    pub const FONT: &str = "skyward/MiSansVF.ttf";
    /// The terminal's monospaced typeface.
    pub const MONO: &str = "skyward/KirkMono-Regular.ttf";
    /// The monospaced typeface's licence, which travels with every copy of
    /// it.
    pub const MONO_LICENSE: &str = "skyward/KirkMono-OFL.txt";
    /// The recovery service binary init starts.
    pub const RECOVERY: &str = "system/bin/recovery";
    /// The first program of a system installed beside the installed one,
    /// which Skyward puts in that system's init_boot image: linked
    /// statically, since it runs before any system's libraries are there.
    pub const SYSTEM_INIT: &str = "skyward/system-init";
    /// The commands install scripts written for other recoveries run that
    /// Skyward answers itself: 7za, avbctl, resetprop and zstd, which a
    /// stock recovery does not carry, and unzip, whose stock version holds
    /// all that `-p` takes out in memory. Each is a link to the recovery
    /// service binary beside it, which runs the command it is started as.
    pub const COMMANDS: [&str; 5] =
        ["system/bin/7za", "system/bin/avbctl", "system/bin/resetprop", "system/bin/unzip", "system/bin/zstd"];
    /// The first property file init loads in recovery mode.
    pub const PROP_DEFAULT: &str = "prop.default";
    /// The scheduling profiles libprocessgroup reads.
    pub const TASK_PROFILES: &str = "system/etc/task_profiles.json";
    /// The init rules that set up file transfer's USB function.
    pub const MTP_RC: &str = "system/etc/init/skyward-mtp.rc";

    /// Whether the running root is Skyward's recovery ramdisk.
    pub fn in_recovery() -> bool {
        std::path::Path::new("/").join(CONFIG).exists()
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct DeviceConfig {
    pub device: Device,
    #[serde(default)]
    pub display: Display,
    #[serde(default)]
    pub modules: Modules,
    #[serde(default)]
    pub touch: Touch,
    #[serde(default)]
    pub partitions: Partitions,
    /// Where the phone keeps the table of its own filesystems, on phones
    /// that name it after their SoC rather than Qualcomm's way.
    #[serde(default)]
    pub block: Block,
    /// Where the firmware the phone's drivers ask for is, on phones whose
    /// recovery leaves it out of their reach.
    #[serde(default)]
    pub firmware: Option<FirmwarePartition>,
    #[serde(default, rename = "service")]
    pub services: Vec<Service>,
    /// The vibration motor's click, on phones that have one.
    #[serde(default)]
    pub haptics: Option<Haptics>,
    /// The phone's USB controller, on a phone whose takes less than the
    /// recovery asks of it in one request.
    #[serde(default)]
    pub usb: Option<Usb>,
    /// The recovery's own logd, on phones whose recovery leaves out
    /// libraries it needs.
    #[serde(default)]
    pub logd: Option<Logd>,
    /// Files the phone's own init hands to an account as it boots, before
    /// the programs that open them start; a recovery runs none of init's
    /// boot actions.
    #[serde(default)]
    pub owners: Vec<Owners>,
    #[serde(default)]
    pub wipe: Wipe,
    #[serde(default)]
    pub backup: Backup,
    /// The phone's WLAN, on phones whose driver the recovery brings up.
    #[serde(default)]
    pub wlan: Option<Wlan>,
    /// Where the phone maker answers which system is the newest, on phones
    /// whose server the recovery knows.
    #[serde(default)]
    pub update: Option<Update>,
    /// The stock build the recovery is made on.
    #[serde(default)]
    pub stock: Option<Stock>,
}

/// The stock build a recovery is made on: the phone maker's full update
/// package of it, whose recovery partition the recovery is built on top
/// of, and that partition as it should come out of the package.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Stock {
    /// The build's version, such as OS4.0.4.0.XPACNXM.
    pub version: String,
    /// Where the package is downloaded from, over HTTPS. A phone the
    /// recovery's maker has only a local image of names none, and then the
    /// stock recovery has to be given to the packer by hand.
    #[serde(default)]
    pub package: String,
    /// The recovery partition's SHA-256, in lowercase hex.
    pub recovery: String,
}

/// What brings the phone's WLAN up inside a recovery, which loads none of
/// it: the driver, what it reads as it starts, and the phone's own
/// wpa_supplicant, which joins networks.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Wlan {
    /// The kernel modules loaded first: on a phone whose WLAN comes up in
    /// stages they are the connectivity chip's own core, which the stages
    /// after rest on. What they depend on loads first.
    pub modules: Vec<String>,
    /// A program of the phone's own that readies what the modules made,
    /// which its init runs once to its end before the WLAN's own modules
    /// load, as MediaTek's loader reads its chip. It has to end well.
    #[serde(default)]
    pub readies: Option<Service>,
    /// The WLAN driver's own kernel modules, loaded once `readies` has
    /// ended. A phone whose driver is among the first modules names none.
    #[serde(default)]
    pub driver: Vec<String>,
    /// Partitions the chip's own programs read as the driver comes up, which
    /// a recovery does not keep mounted otherwise. They are mounted
    /// read-only, and only where nothing is mounted already.
    #[serde(default)]
    pub mounts: Vec<Mount>,
    /// The nodes the drivers make as they load, and the accounts the
    /// phone's own programs open them under. A recovery's ueventd makes
    /// them root's alone; its init hands its own over as it boots, and a
    /// driver's are handed over here as they are made.
    #[serde(default)]
    pub nodes: Vec<Owners>,
    /// Programs the phone's own init keeps running for its WLAN, started
    /// once the modules are in and started again should one end, as the one
    /// that writes the chip's settings.
    #[serde(default)]
    pub programs: Vec<Service>,
    /// The property one of them sets once it has written the chip's
    /// settings, which it does a moment after the driver's node is there.
    /// The switch-on waits for it, for a while.
    #[serde(default)]
    pub settings: Option<Property>,
    /// What is written once they are in, each value to its file, such as
    /// what tells a platform driver it may start the chip.
    #[serde(default)]
    pub writes: Vec<Write>,
    /// How many times the writes are made before the interface is given up
    /// on. A chip whose connectivity part has only just been started
    /// calibrates as it is first switched on, which the write is answered
    /// with an error for, though the chip goes on starting.
    #[serde(default = "one_try")]
    pub attempts: u32,
    /// Files the driver asks the kernel's firmware loader for that are not
    /// where the loader looks in a recovery.
    #[serde(default)]
    pub firmware: Vec<Firmware>,
    /// The network interface the driver makes.
    pub interface: String,
    /// The phone's own wpa_supplicant.
    pub supplicant: String,
    /// Directories for its LD_LIBRARY_PATH, searched in order and before
    /// the libraries of the vendor interface the phone was built against.
    #[serde(default)]
    pub libraries: Vec<String>,
    /// The service it registers with the service directory as it starts,
    /// which the directory takes only from a program the running system
    /// describes.
    pub service: String,
    /// The page the stock system asks over plain HTTP to tell whether a
    /// network reaches the internet, which answers 204 with nothing.
    pub probe: String,
}

/// A value written to a file, such as a switch in sysfs.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Write {
    pub path: String,
    pub value: String,
}

/// A partition mounted read-only for the WLAN's own programs, at the folder
/// the phone's table mounts it at.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Mount {
    /// The partition's name, without the slot it is of.
    pub partition: String,
    /// The folder the phone's own table mounts it at.
    pub at: String,
}

/// The partition holding the firmware images of a phone's processors and
/// radios, which their drivers ask the kernel's firmware loader for, and of
/// the apps its secure world runs. It is mounted where and as the phone's
/// own table mounts it, and shown as well at the folder whose image folder
/// the recovery's own ueventd looks in.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct FirmwarePartition {
    /// The partition's name, without the slot it is of.
    pub partition: String,
}

/// A file a driver asks the firmware loader for, and where it is.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Firmware {
    /// The name the driver asks for, from the top of the loader's folders.
    pub name: String,
    /// Where the file is: a path in the running recovery, or from the top
    /// of `partition`.
    pub path: String,
    /// A partition the recovery does not keep mounted, which is mounted
    /// read-only while the file is read.
    #[serde(default)]
    pub partition: Option<String>,
    /// Whether the phone may be without the file, as it is without the
    /// MAC address until its own system has written one into the folder
    /// its init makes for it: the driver then starts without the file, as
    /// it does in the phone's own system. Any other failure to read it
    /// still ends bringing the WLAN up.
    #[serde(default)]
    pub optional: bool,
}

/// The phone maker's update server, which the stock updater asks about the
/// installed system.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Update {
    /// Where the questions are sent.
    pub server: String,
}

/// What a backup takes in and leaves out beyond what every Android phone
/// keeps the same.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
pub struct Backup {
    /// The partitions that keep the baseband's settings, with the phone's
    /// own identity, and the sensors' calibration.
    #[serde(default)]
    pub efs: Vec<String>,
    /// Folders in the data partition, from its top, that the phone's own
    /// secure world keeps in step with itself, as its own storage and the
    /// fingerprint templates: an older copy written back would not open.
    /// A `*` stands for any one name.
    #[serde(default)]
    pub data_skipped: Vec<String>,
}

/// What erasing on the wipe page takes in beyond the places every Android
/// phone keeps the same.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
pub struct Wipe {
    /// Folders in the data partition where the phone's own programs keep
    /// their logs and dumps: their files go with the logs and crash
    /// records, the folders staying.
    #[serde(default)]
    pub logs: Vec<String>,
}

/// The data partition, which the folders erasing takes in are in.
const DATA: &str = "/data";

/// [`DATA`] as the phone's root names it, without the separator that leads to
/// it: what the first folder of a path inside the data partition is.
const DATA_NAME: &str = "data";

/// The vibration motor: played through the kernel's force-feedback events,
/// its click a waveform its driver keeps or one made from samples at the
/// motor's resonant frequency, which the driver plays as they are given,
/// and the ticks of the screen going off by the power key made too; or, on
/// a phone whose driver takes none of those events, run by that driver as
/// `leds` names it.
#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct Haptics {
    /// The driver's number for a click waveform it keeps, on phones whose
    /// driver plays the waveforms it keeps.
    #[serde(default)]
    pub click: Option<i16>,
    /// The file the driver says the motor's resonant frequency in, in
    /// tenths of a hertz whatever its label.
    #[serde(default)]
    pub resonance: String,
    #[serde(default)]
    pub strength: Strength,
    /// Whether the strength goes into the samples made, each made that
    /// share of itself and played at the driver's full magnitude, on
    /// phones whose driver plays samples at only two strengths whatever
    /// magnitude between none and the full one it is given.
    #[serde(default)]
    pub scale_samples: bool,
    /// A motor a driver runs itself behind the kernel's LED class, as
    /// MediaTek's do: the folder under /sys/class/leds whose `duration` says
    /// for how many milliseconds `activate` runs it. Such a driver takes no
    /// force-feedback events, and the motor has one strength of its own, so
    /// the rest of this section says nothing to it.
    #[serde(default)]
    pub leds: Option<String>,
}

/// How strongly the click plays, each as a share of the most its waveform
/// drives the motor with. The strength slider goes from the lightest to the
/// strongest, each step the same factor stronger.
#[derive(Debug, Clone, Copy, Default, PartialEq, Deserialize)]
pub struct Strength {
    pub lightest: f32,
    pub strongest: f32,
}

/// The phone's USB controller, on a phone whose takes less than the
/// recovery asks of it in one request.
#[derive(Debug, Clone, Copy, PartialEq, Deserialize)]
pub struct Usb {
    /// The most bytes one request moves. MediaTek's controller takes no
    /// more than 65532 at a time and answers a longer request as not
    /// supported, where the recovery moves a megabyte in one request.
    pub longest_request: usize,
}

/// What the recovery's own logd, which keeps what programs log for
/// logcat, needs from the installed system before it can start.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Logd {
    /// Libraries of the installed system it loads that the recovery's own
    /// library folder lacks, put there before it is started.
    pub libraries: Vec<String>,
}

/// Files the phone's own init hands to one account as it boots, each given
/// the same mode, as a run of its chown and chmod lines does: device nodes,
/// and the kernel's switches that the phone's own programs open.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Owners {
    pub user: String,
    pub group: String,
    /// The mode init's chmod lines give them, written as an octal number.
    pub mode: u32,
    pub paths: Vec<String>,
}

/// A name as each language the pages speak writes it: Chinese in
/// simplified and in traditional characters, and English.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Names {
    pub hans: String,
    pub hant: String,
    pub en: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Device {
    pub codename: String,
    #[serde(default)]
    pub brand: String,
    #[serde(default)]
    pub model: String,
    #[serde(default = "default_true")]
    pub ab: bool,
    /// Where the reboot page offers to send the phone, by name: `system`,
    /// `recovery`, `fastboot`, `bootloader`, `edl`, `off`. All where none
    /// is named; a phone whose bootloader is a different path from
    /// fastboot's, as a MediaTek's is, leaves `edl` out when it has no use
    /// for it.
    #[serde(default)]
    pub reboot_targets: Vec<String>,
    /// Open the data partition as the recovery starts, where a phone keeps
    /// its files under a key the secure world gives without a password.
    #[serde(default)]
    pub decrypt_on_boot: bool,
    /// SoC marketing name shown on the About page.
    #[serde(default)]
    pub soc: Option<Names>,
    /// System property that carries the vendor OS version.
    #[serde(default = "default_os_version_prop")]
    pub os_version_prop: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct Display {
    #[serde(default)]
    pub width: u32,
    #[serde(default)]
    pub height: u32,
    #[serde(default)]
    pub density: u32,
    /// Marketed screen diagonal in inches.
    #[serde(default)]
    pub diagonal: Option<f32>,
    /// How round the screen's corners are, as a radius in pixels; a page
    /// sliding over another rounds its leading corners to it.
    #[serde(default)]
    pub corner_radius: u32,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Modules {
    /// Partitions the phone keeps its kernel modules on, searched in order.
    #[serde(default = "default_module_sources")]
    pub sources: Vec<String>,
    /// Modules the recovery loads at startup that first-stage init leaves
    /// out, such as the touchscreen driver. Dependencies come from the
    /// source's modules.dep and load first.
    #[serde(default)]
    pub load: Vec<String>,
}

impl Default for Modules {
    fn default() -> Self {
        Self { sources: default_module_sources(), load: Vec::new() }
    }
}

/// The touchscreen, on phones whose touch controller is to be told
/// something before a recovery can read touches from it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
pub struct Touch {
    /// Input devices by name that are not the touchscreen, though they report
    /// themselves as one: the virtual panel a phone's own touch driver makes
    /// beside the real one, which a recovery would otherwise take for it.
    #[serde(default)]
    pub ignore: Vec<String>,
    /// What is written once the touchscreen's input device has appeared,
    /// each value to its file: the driver makes that device as the last
    /// step of starting the controller.
    #[serde(default)]
    pub writes: Vec<Write>,
}

/// Partitions as the phone itself mounts them.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
pub struct Partitions {
    /// Partitions the phone's own programs and drivers use where its own
    /// table mounts them, mounted there as that table says before any of
    /// them starts.
    #[serde(default)]
    pub mounted: Vec<String>,
}

/// What the recovery reads of the phone's own storage: where its table of
/// filesystems is, which says where each one is and how it is mounted.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
pub struct Block {
    /// The files holding the phone's own table, read together in the order
    /// given, as a Qualcomm phone's vendor and odm copies are. A phone
    /// names its table after its SoC or its storage controller, so one
    /// phone's file is another's absence. Naming none keeps the Qualcomm
    /// pair, which is what every phone without this section reads: those
    /// phones' tables are found nowhere else, and a phone's own first-stage
    /// init reads just this one file.
    #[serde(default)]
    pub fstab_files: Vec<String>,
}

/// A program from the phone's own partitions that the recovery keeps
/// running, such as the touch processing of a panel that hands raw frames
/// to the host.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Service {
    pub path: String,
    /// What the program is given after its own path, as init gives a
    /// service the words after its path.
    #[serde(default)]
    pub args: Vec<String>,
    /// Directories for LD_LIBRARY_PATH, searched in order.
    #[serde(default)]
    pub libraries: Vec<String>,
    /// The program runs once, to its end, as a service of init's marked
    /// oneshot does: it is not started again, the programs after it start
    /// once it has ended, and it has to end well.
    #[serde(default)]
    pub oneshot: bool,
    /// A property the program sets once it is ready for the rest. Programs
    /// are started in the order they are written, and one that says it has
    /// something to wait for holds up the ones after it.
    #[serde(default)]
    pub ready_property: Option<String>,
    /// A service the program registers with the phone's service directory
    /// once it is ready.
    #[serde(default)]
    pub ready_service: Option<String>,
    /// Services the program registers besides that one, which the
    /// directory takes only when they are described to it as well.
    #[serde(default)]
    pub registers: Vec<String>,
    /// A service the program registers with the other directory, the one
    /// the phone's hardware services of the older kind use. It is written
    /// as the interface and then which of them it is.
    #[serde(default)]
    pub ready_hardware_service: Option<String>,
    /// Where one model's hardware comes in more than one build, the
    /// installed system's own properties say which build it is: the program
    /// runs only where the property has this value.
    #[serde(default)]
    pub when: Option<Property>,
    /// The user the program runs as, as the phone's own init runs it, by
    /// the name Android gives the account; root where none is given. What
    /// the program makes in the data partition is then that user's, as it
    /// is when the phone runs it, and the phone's own copy of the program
    /// can still read and remove it.
    #[serde(default)]
    pub user: Option<String>,
    /// Its group and then the others it is in, as init's group line names
    /// them.
    #[serde(default)]
    pub groups: Vec<String>,
    /// What it may do of what only root may, as init's capabilities line
    /// names it: it keeps these alone, through its change of user.
    #[serde(default)]
    pub capabilities: Vec<String>,
}

/// The kernel's capabilities, by the names init's capabilities lines give
/// them, in the order the kernel numbers them.
const CAPABILITIES: [&str; 41] = [
    "CHOWN",
    "DAC_OVERRIDE",
    "DAC_READ_SEARCH",
    "FOWNER",
    "FSETID",
    "KILL",
    "SETGID",
    "SETUID",
    "SETPCAP",
    "LINUX_IMMUTABLE",
    "NET_BIND_SERVICE",
    "NET_BROADCAST",
    "NET_ADMIN",
    "NET_RAW",
    "IPC_LOCK",
    "IPC_OWNER",
    "SYS_MODULE",
    "SYS_RAWIO",
    "SYS_CHROOT",
    "SYS_PTRACE",
    "SYS_PACCT",
    "SYS_ADMIN",
    "SYS_BOOT",
    "SYS_NICE",
    "SYS_RESOURCE",
    "SYS_TIME",
    "SYS_TTY_CONFIG",
    "MKNOD",
    "LEASE",
    "AUDIT_WRITE",
    "AUDIT_CONTROL",
    "SETFCAP",
    "MAC_OVERRIDE",
    "MAC_ADMIN",
    "SYSLOG",
    "WAKE_ALARM",
    "BLOCK_SUSPEND",
    "AUDIT_READ",
    "PERFMON",
    "BPF",
    "CHECKPOINT_RESTORE",
];

/// The kernel's number for a capability, by the name init's capabilities
/// line gives it.
pub fn capability(name: &str) -> Option<u32> {
    CAPABILITIES.iter().position(|c| *c == name).map(|n| n as u32)
}

/// Check a program of the phone's own, as any section that starts one
/// writes it.
fn check_program(what: &str, s: &Service) -> Result<()> {
    ensure!(s.user.is_none() || !s.groups.is_empty(), "{what} {}: a program given a user is given its group too", s.path);
    for name in s.user.iter().chain(&s.groups) {
        ensure!(!name.is_empty() && !name.contains(char::is_whitespace), "{what} {}: {name:?} is not an account's name", s.path);
    }
    for name in &s.capabilities {
        ensure!(capability(name).is_some(), "{what} {}: {name} is not a capability init knows", s.path);
    }
    Ok(())
}

/// Check a run of the phone's own files given to an account, as any section
/// that names one writes them.
fn check_given(what: &str, runs: &[Owners]) -> Result<()> {
    for run in runs {
        for name in [&run.user, &run.group] {
            ensure!(!name.is_empty() && !name.contains(char::is_whitespace), "{what} {name:?} is not an account's name");
        }
        ensure!(run.mode <= 0o7777, "{what} mode {:o} is not a file's mode", run.mode);
        ensure!(!run.paths.is_empty(), "{what} the run for {}:{} names no file", run.user, run.group);
        for file in &run.paths {
            ensure!(phone_file(file), "{what} paths: {file} is not an absolute path to a file");
        }
    }
    Ok(())
}

/// A property of the installed system, and a value it may have.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Property {
    pub property: String,
    pub value: String,
}

impl Service {
    /// Whether the program, or a directory it loads libraries from, is
    /// under `dir`: without what is mounted there it cannot start again.
    pub fn uses(&self, dir: &Path) -> bool {
        Path::new(&self.path).starts_with(dir) || self.libraries.iter().any(|l| Path::new(l).starts_with(dir))
    }

    /// Whether the program is this phone's to run, by the installed
    /// system's own properties.
    pub fn runs_on(&self, props: &HashMap<String, String>) -> bool {
        self.when.as_ref().is_none_or(|p| props.get(&p.property) == Some(&p.value))
    }
}

fn default_true() -> bool {
    true
}

/// All the places a phone can restart to, where none is named.
pub fn all_reboot_targets() -> Vec<String> {
    ["system", "recovery", "fastboot", "bootloader", "edl", "off"].map(str::to_string).to_vec()
}

/// One try at the WLAN's writes, which is what a phone whose chip needs
/// nothing more than them gets.
fn one_try() -> u32 {
    1
}

fn default_os_version_prop() -> String {
    "ro.build.display.id".into()
}

fn default_module_sources() -> Vec<String> {
    vec!["vendor_boot".into(), "vendor_dlkm".into(), "vendor".into()]
}

/// The folders of a path as the phone's own Linux would read it, and whether
/// it starts at the phone's root: nothing, if the path is not one the phone
/// could read at all.
///
/// A configuration is written for the phone but read on a computer that is
/// not the phone, and a path read as that computer's own is read wrong there:
/// a Windows host takes `/data` as a folder of whichever drive it was asked
/// from rather than an absolute one, treats `\` as a separator, and reads
/// `C:` as a path's prefix. So the sections that name files of the phone
/// split on the phone's separator instead, and reach the same reading of the
/// same configuration wherever the configuration is read: the phone's.
fn phone_path(path: &str) -> Option<(bool, Vec<&str>)> {
    // A backslash is one character of a name on the phone and a separator on
    // the computers the phone's maker also ships, so a path holding one is
    // refused rather than read two ways. An empty folder is a doubled or a
    // trailing separator, which no section here means.
    if path.contains('\\') {
        return None;
    }
    let (rooted, below) = match path.strip_prefix('/') {
        Some(below) => (true, below),
        None => (false, path),
    };
    let folders: Vec<&str> = below.split('/').collect();
    folders.iter().all(|f| !f.is_empty()).then_some((rooted, folders))
}

/// Whether a path names its folders down to one file of the phone's, without
/// a step back out of the folder it starts in: `.` and `..` name steps, not
/// folders, and a configuration checked for a plain path means neither.
fn plain(folders: &[&str]) -> bool {
    !folders.is_empty() && folders.iter().all(|f| *f != "." && *f != "..")
}

/// Whether a configuration names a file of the phone by its absolute path: a
/// plain path from the phone's root. The phone's root itself names no file,
/// and a path with a trailing separator or a step back is refused.
fn phone_file(path: &str) -> bool {
    phone_path(path).is_some_and(|(rooted, folders)| rooted && plain(&folders))
}

/// Whether a configuration names a file of the phone by a path from the
/// phone's root, plain or not: the file a driver says a value in, which one
/// section asks no more of than that it is reached from the root.
fn phone_absolute(path: &str) -> bool {
    phone_path(path).is_some_and(|(rooted, _)| rooted)
}

/// Whether a configuration names a place below one folder of the phone by its
/// path from the top of that folder: a plain path that does not start at the
/// phone's root, the way a name below a partition's mount point is written.
fn phone_below(path: &str) -> bool {
    phone_path(path).is_some_and(|(rooted, folders)| !rooted && plain(&folders))
}

/// Whether a configuration names a folder inside the data partition by its
/// path from the phone's root: a plain path of more than the data partition's
/// own name, so that neither the partition itself nor a step back out of it
/// erases with the logs.
fn phone_folder_in_data(path: &str) -> bool {
    phone_path(path).is_some_and(|(rooted, folders)| rooted && plain(&folders) && folders.len() > 1 && folders[0] == DATA_NAME)
}

/// The phone a device configuration is for, read on its own: the
/// configuration a newer build of Skyward carries may hold what this build
/// does not read.
pub fn codename(text: &str) -> Result<String> {
    #[derive(Deserialize)]
    struct Named {
        device: NamedDevice,
    }
    #[derive(Deserialize)]
    struct NamedDevice {
        codename: String,
    }
    let named: Named = toml::from_str(text).context("parse device config")?;
    Ok(named.device.codename)
}

impl DeviceConfig {
    pub fn load(path: impl AsRef<Path>) -> Result<Self> {
        let p = path.as_ref();
        let text = std::fs::read_to_string(p)
            .with_context(|| format!("read config {}", p.display()))?;
        Self::parse(&text)
    }

    pub fn parse(text: &str) -> Result<Self> {
        let cfg: DeviceConfig = toml::from_str(text).context("parse device config")?;
        for log in &cfg.wipe.logs {
            ensure!(phone_folder_in_data(log), "[wipe] logs: {log} is not a folder inside {DATA}");
        }
        for name in &cfg.backup.efs {
            ensure!(!name.is_empty() && !name.contains('/'), "[backup] efs: {name} is not a partition's name");
        }
        if let Some(firmware) = &cfg.firmware {
            let name = &firmware.partition;
            ensure!(!name.is_empty() && !name.contains('/'), "[firmware] partition: {name} is not a partition's name");
        }
        for name in &cfg.partitions.mounted {
            ensure!(!name.is_empty() && !name.contains('/'), "[partitions] mounted: {name} is not a partition's name");
        }
        for file in &cfg.block.fstab_files {
            ensure!(phone_file(file), "[block] fstab_files: {file} is not an absolute path to a file");
        }
        for s in cfg.services.iter().filter(|s| s.oneshot) {
            let waits = s.ready_property.is_some() || s.ready_service.is_some() || s.ready_hardware_service.is_some();
            ensure!(
                !waits && s.registers.is_empty(),
                "[[service]] {}: a program run once is ready when it ends, and registers nothing",
                s.path
            );
        }
        for s in &cfg.services {
            check_program("[[service]]", s)?;
        }
        for folder in &cfg.backup.data_skipped {
            ensure!(phone_below(folder), "[backup] data_skipped: {folder} is not a path from the top of {DATA}");
        }
        if let Some(haptics) = &cfg.haptics {
            if let Some(folder) = &haptics.leds {
                ensure!(phone_absolute(folder), "[haptics] leds: {folder} is not an absolute path");
            } else {
                let file = &haptics.resonance;
                ensure!(phone_absolute(file), "[haptics] resonance: {file} is not an absolute path");
                let Strength { lightest, strongest } = haptics.strength;
                ensure!(
                    0.0 < lightest && lightest < strongest && strongest <= 1.0,
                    "[haptics] strength: {lightest} and {strongest} are not shares rising from above 0 to at most 1"
                );
            }
        }
        if let Some(usb) = &cfg.usb {
            ensure!(usb.longest_request >= 1024, "[usb] longest_request: {} is less than a packet, which is 1024 bytes at most", usb.longest_request);
        }
        if let Some(logd) = &cfg.logd {
            for library in &logd.libraries {
                ensure!(phone_file(library), "[logd] libraries: {library} is not an absolute path to a file");
            }
        }
        check_given("[[owners]]", &cfg.owners)?;
        if let Some(stock) = &cfg.stock {
            ensure!(!stock.version.is_empty(), "[stock] version: a build's version is named");
            // A phone whose full package no one has measured a download
            // address for names none: its stock recovery then comes from a
            // local image, given to the packer by hand. What is named must
            // still be the package of the build named.
            if !stock.package.is_empty() {
                let name = stock.package.rsplit('/').next().unwrap_or_default();
                ensure!(
                    stock.package.starts_with("https://") && name.ends_with(".zip") && name.contains(&stock.version),
                    "[stock] package: {} is not an HTTPS address of the full package of {}",
                    stock.package,
                    stock.version
                );
            }
            ensure!(
                stock.recovery.len() == 64 && stock.recovery.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
                "[stock] recovery: {} is not a SHA-256 in lowercase hex",
                stock.recovery
            );
        }
        if let Some(wlan) = &cfg.wlan {
            ensure!(wlan.probe.starts_with("http://"), "[wlan] probe: {} is not a plain HTTP address", wlan.probe);
            ensure!(wlan.attempts >= 1, "[wlan] attempts: {} is not a number of tries", wlan.attempts);
            check_given("[wlan] nodes", &wlan.nodes)?;
            for mount in &wlan.mounts {
                ensure!(!mount.partition.is_empty() && !mount.partition.contains('/'), "[wlan] mounts: {} is not a partition's name", mount.partition);
                ensure!(phone_file(&mount.at), "[wlan] mounts: {} is not an absolute path to mount at", mount.at);
            }
            if let Some(settings) = &wlan.settings {
                ensure!(!settings.property.is_empty() && !settings.property.contains(char::is_whitespace), "[wlan] settings: {:?} is not a property's name", settings.property);
            }
            if let Some(readies) = &wlan.readies {
                check_program("[wlan] readies", readies)?;
                let waits = readies.ready_property.is_some() || readies.ready_service.is_some() || readies.ready_hardware_service.is_some();
                ensure!(!waits && readies.registers.is_empty(), "[wlan] readies {}: a program run once is ready when it ends, and registers nothing", readies.path);
            }
            for program in &wlan.programs {
                check_program("[wlan] programs", program)?;
            }
            for file in &wlan.firmware {
                ensure!(phone_below(&file.name), "[wlan] firmware: {} is not a name from the top of the loader's folders", file.name);
                match &file.partition {
                    Some(partition) => {
                        ensure!(
                            !partition.is_empty() && !partition.contains('/'),
                            "[wlan] firmware: {partition} is not a partition's name"
                        );
                        ensure!(phone_below(&file.path), "[wlan] firmware: {} is not a path from the top of {partition}", file.path);
                    }
                    None => ensure!(phone_absolute(&file.path), "[wlan] firmware: {} is not an absolute path", file.path),
                }
            }
        }
        Ok(cfg)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_phones_paths_mean_the_same_on_every_host_that_reads_them() {
        // The checks a configuration is put through ask the phone's own
        // Linux about paths, not the computer reading the file: a Windows
        // host, where `/data/miuilog` is a folder of whichever drive it was
        // asked from, refused nezha's own configuration for it, and the
        // packer run there fails the same way the tests did.
        for phone in [
            include_str!("../../../devices/nezha.toml"),
            include_str!("../../../devices/ishtar.toml"),
            include_str!("../../../devices/cannon.toml"),
        ] {
            let cfg = DeviceConfig::parse(phone).expect("a phone's own paths are the phone's");
            for log in &cfg.wipe.logs {
                assert!(phone_folder_in_data(log), "{log} is inside {DATA}");
            }
            for file in cfg.block.fstab_files.iter().chain(cfg.logd.iter().flat_map(|l| &l.libraries)) {
                assert!(phone_file(file), "{file} is a file of the phone's");
            }
            for folder in &cfg.backup.data_skipped {
                assert!(phone_below(folder), "{folder} is below the data partition's top");
            }
        }
        // What the phone's own init would not read either: a host's path
        // with its drive and its own separator, and a path that steps back
        // out of the folder it is checked to be in, are refused wherever
        // they are read.
        assert!(DeviceConfig::parse("[device]\ncodename = \"x\"\n[wipe]\nlogs = [\"C:\\\\data\\\\miuilog\"]\n").is_err());
        for bad in ["/data/../system", "/data/./log", "/data//log", "/data/log/"] {
            let text = format!("[device]\ncodename = \"x\"\n[wipe]\nlogs = [\"{bad}\"]\n");
            assert!(DeviceConfig::parse(&text).is_err(), "{bad} is refused");
        }
    }

    #[test]
    fn the_commands_sit_beside_the_recovery_service_binary() {
        let folder = |path: &str| Path::new(path).parent().map(Path::to_path_buf);
        for command in ramdisk::COMMANDS {
            assert_eq!(folder(command), folder(ramdisk::RECOVERY), "{command}");
        }
    }

    #[test]
    fn parses_minimal() {
        let cfg = DeviceConfig::parse("[device]\ncodename = \"nezha\"\n").unwrap();
        assert_eq!(cfg.device.codename, "nezha");
        assert!(cfg.device.ab);
        assert_eq!(cfg.device.os_version_prop, "ro.build.display.id");
        assert_eq!(cfg.modules.sources, default_module_sources());
        assert!(cfg.modules.load.is_empty());
        assert_eq!((cfg.firmware, cfg.wlan, cfg.update), (None, None, None), "a phone may have none of them");
        assert_eq!(cfg.logd, None, "a recovery's own logd usually has all it needs");
        assert!(cfg.block.fstab_files.is_empty(), "a phone that names no table is read where a Qualcomm phone's table is");
    }

    #[test]
    fn the_table_a_phone_keeps_can_be_named_after_its_soc() {
        let base = "[device]\ncodename = \"x\"\n[block]\n";
        let cannon = DeviceConfig::parse(&format!("{base}fstab_files = [\"/vendor/etc/fstab.mt6853\", \"/vendor/etc/fstab.emmc\"]\n")).unwrap();
        assert_eq!(cannon.block.fstab_files, ["/vendor/etc/fstab.mt6853", "/vendor/etc/fstab.emmc"]);
        assert_eq!(
            DeviceConfig::parse(&format!("{base}fstab_files = []\n")).unwrap().block.fstab_files,
            Vec::<String>::new(),
            "an empty list is the Qualcomm pair, not a phone that reads no table at all"
        );
        for bad in ["vendor/etc/fstab.x", "/", "/vendor/../etc/fstab.x", "/vendor/etc/", ""] {
            assert!(DeviceConfig::parse(&format!("{base}fstab_files = [\"{bad}\"]\n")).is_err(), "{bad} is refused");
        }
        // One file is enough for a phone whose table lives in one place: the
        // list is a list because a Qualcomm phone's table is kept in two, not
        // because a phone must name two.
        let one = DeviceConfig::parse(&format!("{base}fstab_files = [\"/vendor/etc/fstab.mt6853\"]\n")).unwrap();
        assert_eq!(one.block.fstab_files.len(), 1, "a phone naming one file reads one file");
    }

    #[test]
    fn nezha_gives_its_logd_the_libraries_its_recovery_leaves_out() {
        let cfg = DeviceConfig::parse(include_str!("../../../devices/nezha.toml")).unwrap();
        let logd = cfg.logd.expect("the 17 Ultra's recovery leaves out what its logd loads");
        assert_eq!(logd.libraries, ["/mnt/system/system/lib64/libsysutils.so", "/mnt/system/system/lib64/libcap.so"]);
        let ishtar = DeviceConfig::parse(include_str!("../../../devices/ishtar.toml")).unwrap();
        assert_eq!(ishtar.logd, None, "the 13 Ultra's recovery carries both");
    }

    #[test]
    fn ishtar_clicks_with_a_waveform_its_driver_keeps() {
        let cfg = DeviceConfig::parse(include_str!("../../../devices/ishtar.toml")).unwrap();
        let haptics = cfg.haptics.expect("the 13 Ultra has a motor");
        assert_eq!((haptics.click, haptics.resonance.as_str()), (Some(0), "/sys/class/qcom-haptics/lra_frequency_hz"));
        assert_eq!(haptics.strength, Strength { lightest: 0.5, strongest: 1.0 });
        assert!(!haptics.scale_samples, "its strength is the magnitude its driver is given");
    }

    #[test]
    fn socrates_clicks_with_samples_made_as_strong_as_the_slider_says() {
        let cfg = DeviceConfig::parse(include_str!("../../../devices/socrates.toml")).unwrap();
        let haptics = cfg.haptics.expect("the K60 Pro has a motor");
        assert_eq!((haptics.click, haptics.resonance.as_str()), (None, "/sys/class/qcom-haptics/lra_frequency_hz"));
        assert_eq!(haptics.strength, Strength { lightest: 0.15, strongest: 1.0 });
        assert!(haptics.scale_samples, "its driver plays samples at two strengths alone");
    }

    #[test]
    fn a_click_is_kept_or_made_and_its_strengths_rise() {
        let with = |body: &str| DeviceConfig::parse(&format!("[device]\ncodename = \"x\"\n[haptics]\n{body}\n"));
        let (strength, resonance) = ("strength = { lightest = 0.25, strongest = 1.0 }", "resonance = \"/sys/class/qcom-haptics/lra_frequency_hz\"");
        assert!(with(&format!("{resonance}\n{strength}")).is_ok(), "a click made");
        assert!(with(&format!("click = 0\n{resonance}\n{strength}")).is_ok(), "a click kept");
        assert!(with(&format!("click = 0\n{strength}")).is_err(), "no motor's resonance to make the ticks at");
        assert!(with(&format!("resonance = \"sys/f\"\n{strength}")).is_err(), "a file named from nowhere");
        assert!(with(resonance).is_err(), "a click without its strengths");
        assert!(with("leds = \"/sys/class/leds/vibrator\"").is_ok(), "a motor its driver runs by itself");
        assert!(with("leds = \"sys/class/leds/vibrator\"").is_err(), "a folder named from nowhere");
        for (lightest, strongest) in [(0.0, 0.5), (0.5, 0.5), (0.5, 0.25), (0.25, 1.5)] {
            let s = format!("{resonance}\nstrength = {{ lightest = {lightest:?}, strongest = {strongest:?} }}");
            assert!(with(&s).is_err(), "{lightest} to {strongest} is refused");
        }
    }

    #[test]
    fn a_controller_takes_at_least_a_packets_worth_in_one_request() {
        let with = |body: &str| DeviceConfig::parse(&format!("[device]\ncodename = \"x\"\n[usb]\n{body}\n"));
        assert!(with("longest_request = 65532").is_ok(), "as much as MediaTek's controller takes");
        assert!(with("longest_request = 1048576").is_ok(), "more than the recovery asks says nothing");
        assert!(with("longest_request = 1024").is_ok(), "one packet of the largest size");
        assert!(with("longest_request = 512").is_err(), "less than a packet at SuperSpeed");
        assert!(with("").is_err(), "nothing is said of what it takes");
    }

    #[test]
    fn a_library_for_logd_is_an_absolute_path_to_a_file() {
        let with = |library: &str| DeviceConfig::parse(&format!("[device]\ncodename = \"x\"\n[logd]\nlibraries = [\"{library}\"]\n"));
        assert!(with("/mnt/system/system/lib64/libcap.so").is_ok());
        for bad in ["lib64/libcap.so", "/", "/mnt/system/../lib64/libcap.so", ""] {
            assert!(with(bad).is_err(), "{bad} is refused");
        }
    }

    #[test]
    fn files_handed_over_name_their_accounts_a_mode_and_absolute_paths() {
        let with = |body: &str| DeviceConfig::parse(&format!("[device]\ncodename = \"x\"\n[[owners]]\n{body}\n"));
        let ok = with("user = \"system\"\ngroup = \"system\"\nmode = 0o664\npaths = [\"/dev/xiaomi-touch\"]").unwrap();
        assert_eq!(ok.owners, [Owners { user: "system".into(), group: "system".into(), mode: 0o664, paths: vec!["/dev/xiaomi-touch".into()] }]);
        assert!(with("user = \"system\"\ngroup = \"system\"\nmode = 0o664\npaths = []").is_err(), "no file");
        assert!(with("user = \"sys tem\"\ngroup = \"system\"\nmode = 0o664\npaths = [\"/dev/a\"]").is_err());
        assert!(with("user = \"system\"\ngroup = \"system\"\nmode = 0o17777\npaths = [\"/dev/a\"]").is_err(), "not a file's mode");
        for bad in ["dev/a", "/", "/sys/../dev/a"] {
            assert!(with(&format!("user = \"system\"\ngroup = \"system\"\nmode = 0o664\npaths = [\"{bad}\"]")).is_err(), "{bad} is refused");
        }
        assert!(DeviceConfig::parse("[device]\ncodename = \"x\"\n").unwrap().owners.is_empty(), "a phone may need none");
    }

    #[test]
    fn parses_nezha() {
        let cfg = DeviceConfig::parse(include_str!("../../../devices/nezha.toml")).unwrap();
        assert_eq!(cfg.device.codename, "nezha");
        assert_eq!(cfg.device.os_version_prop, "ro.mi.os.version.incremental");
        let soc = cfg.device.soc.expect("nezha names its SoC");
        assert_eq!(soc.hans, "第五代骁龙®8至尊版移动平台");
        assert_eq!(soc.en, "Snapdragon® 8 Elite Gen 5 Mobile Platform");
        assert_eq!(cfg.display.width, 1200);
        assert_eq!(cfg.display.diagonal, Some(6.9));
        assert_eq!(cfg.modules.load, ["synaptics_tcm2"]);
        assert_eq!(
            cfg.touch.writes,
            [Write { path: "/sys/class/touch/touch_dev/enable_touch_raw".into(), value: "0".into() }],
            "its controller reports positions itself"
        );
        assert_eq!(cfg.firmware, Some(FirmwarePartition { partition: "modem".into() }));
        assert_eq!(cfg.partitions.mounted, ["persist"], "the secure world keeps its own files there");
        let [post_boot] = &cfg.services[..] else { panic!("one program: those that use the phone's keys are read from the phone's own partitions") };
        assert_eq!(post_boot.path, "/vendor/bin/sh");
        assert!(post_boot.oneshot, "the system's own settings for after start are made once");
        assert_eq!(post_boot.args, ["/vendor/bin/init.kernel.post_boot.sh"]);
        assert_eq!(post_boot.libraries, ["/system/lib64", "/vendor/lib64"], "it loads the recovery's own libraries first");
        let haptics = cfg.haptics.expect("the 17 Ultra has a motor");
        assert_eq!((haptics.click, haptics.resonance.as_str()), (None, "/sys/class/qcom-haptics/lra_frequency_hz"), "its click is made");
        assert_eq!(haptics.strength, Strength { lightest: 0.25, strongest: 0.75 }, "past three quarters the motor rattles");
        assert_eq!(cfg.backup.efs, ["modemst1", "modemst2", "fsg", "fsc", "persist"]);
        assert!(cfg.backup.data_skipped.contains(&"vendor/goodix".to_string()));
        assert!(cfg.wipe.logs.contains(&"/data/vendor/bsplog".to_string()));
    }

    #[test]
    fn a_program_runs_only_where_the_property_has_its_value() {
        let base = "[device]\ncodename = \"x\"\n[[service]]\npath = \"/odm/bin/a\"\n";
        let only = DeviceConfig::parse(&format!("{base}when = {{ property = \"ro.sku\", value = \"p\" }}\n")).unwrap();
        let always = DeviceConfig::parse(base).unwrap();
        let props = |v: Option<&str>| -> HashMap<String, String> { v.map(|v| ("ro.sku".to_string(), v.to_string())).into_iter().collect() };
        for (value, runs) in [(Some("p"), true), (Some("q"), false), (None, false)] {
            assert_eq!(only.services[0].runs_on(&props(value)), runs, "with ro.sku {value:?}");
            assert!(always.services[0].runs_on(&props(value)));
        }
    }

    #[test]
    fn a_program_run_once_waits_for_nothing_and_registers_nothing() {
        let base = "[device]\ncodename = \"x\"\n[[service]]\npath = \"/vendor/bin/sh\"\nargs = [\"/vendor/bin/a.sh\"]\noneshot = true\n";
        let once = DeviceConfig::parse(base).unwrap();
        assert!(once.services[0].oneshot);
        assert_eq!(once.services[0].args, ["/vendor/bin/a.sh"]);
        assert!(DeviceConfig::parse(&format!("{base}ready_property = \"vendor.a\"\n")).is_err());
        assert!(DeviceConfig::parse(&format!("{base}ready_service = \"a.IA/default\"\n")).is_err());
        assert!(DeviceConfig::parse(&format!("{base}registers = [\"a.IB/default\"]\n")).is_err());
        let kept = DeviceConfig::parse("[device]\ncodename = \"x\"\n[[service]]\npath = \"/vendor/bin/a\"\n").unwrap();
        assert!(!kept.services[0].oneshot && kept.services[0].args.is_empty(), "a program is kept running unless it says otherwise");
    }

    #[test]
    fn a_program_runs_as_its_user_in_its_groups_keeping_named_capabilities() {
        let base = "[device]\ncodename = \"x\"\n[[service]]\npath = \"/odm/bin/a\"\n";
        let root = DeviceConfig::parse(base).unwrap();
        let s = &root.services[0];
        assert_eq!((s.user.as_ref(), s.groups.len(), s.capabilities.len()), (None, 0, 0), "root, as init runs one that names no user");
        let named = DeviceConfig::parse(&format!("{base}user = \"system\"\ngroups = [\"system\", \"drmrpc\"]\ncapabilities = [\"WAKE_ALARM\"]\n")).unwrap();
        let s = &named.services[0];
        assert_eq!((s.user.as_deref(), &s.groups[..], &s.capabilities[..]), (Some("system"), &["system".to_string(), "drmrpc".to_string()][..], &["WAKE_ALARM".to_string()][..]));
        assert!(DeviceConfig::parse(&format!("{base}user = \"system\"\n")).is_err(), "a user without its group");
        assert!(DeviceConfig::parse(&format!("{base}user = \"system\"\ngroups = [\"system\"]\ncapabilities = [\"WAKE\"]\n")).is_err(), "no such capability");
        assert!(DeviceConfig::parse(&format!("{base}user = \"sys tem\"\ngroups = [\"system\"]\n")).is_err());
        assert_eq!(
            [capability("CHOWN"), capability("SETPCAP"), capability("WAKE_ALARM"), capability("BLOCK_SUSPEND"), capability("CHECKPOINT_RESTORE"), capability("CAP_CHOWN")],
            [Some(0), Some(8), Some(35), Some(36), Some(40), None],
            "numbered as the kernel numbers them, named as init names them"
        );
    }

    #[test]
    fn each_phones_programs_run_as_their_init_scripts_run_them() {
        let nezha = DeviceConfig::parse(include_str!("../../../devices/nezha.toml")).unwrap();
        let ishtar = DeviceConfig::parse(include_str!("../../../devices/ishtar.toml")).unwrap();
        for s in nezha.services.iter().chain(&ishtar.services) {
            assert!(s.user.is_some(), "{} names the user its init script does", s.path);
        }
        let find = |cfg: &DeviceConfig, path: &str| cfg.services.iter().find(|s| s.path == path).cloned().expect("listed");
        let post_boot = find(&nezha, "/vendor/bin/sh");
        assert_eq!((post_boot.user.as_deref(), &post_boot.groups[..]), (Some("root"), &["root", "system", "wakelock", "graphics"].map(str::to_string)[..]));
        let touch = find(&ishtar, "/odm/bin/touch_report");
        assert_eq!((touch.user.as_deref(), &touch.capabilities[..]), (Some("system"), &["SYS_NICE".to_string()][..]));
    }

    #[test]
    fn each_phone_names_the_stock_build_its_recovery_is_made_on() {
        for (text, version) in [
            (include_str!("../../../devices/nezha.toml"), "OS4.0.4.0.XPACNXM"),
            (include_str!("../../../devices/ishtar.toml"), "OS3.0.308.0.WMACNXM"),
            (include_str!("../../../devices/pudding.toml"), "OS4.0.4.0.XPCCNXM"),
            (include_str!("../../../devices/pandora.toml"), "OS4.0.4.0.XBLCNXM"),
            (include_str!("../../../devices/popsicle.toml"), "OS4.0.4.0.XPBCNXM"),
            (include_str!("../../../devices/myron.toml"), "OS4.0.4.0.XPMCNXM"),
            (include_str!("../../../devices/songyuan.toml"), "OS4.0.4.0.XGNCNXM"),
            (include_str!("../../../devices/athens.toml"), "OS4.0.4.0.XPICNXM"),
            (include_str!("../../../devices/fuxi.toml"), "OS3.0.309.0.WMCCNXM"),
            (include_str!("../../../devices/nuwa.toml"), "OS3.0.312.0.WMBCNXM"),
            (include_str!("../../../devices/socrates.toml"), "OS3.0.304.0.WMKCNXM"),
            (include_str!("../../../devices/houji.toml"), "OS3.0.307.0.WNCCNXM"),
            (include_str!("../../../devices/shennong.toml"), "OS3.0.309.0.WNBCNXM"),
            (include_str!("../../../devices/aurora.toml"), "OS3.0.308.0.WNACNXM"),
            (include_str!("../../../devices/dada.toml"), "OS3.0.307.0.WOCCNXM"),
            (include_str!("../../../devices/haotian.toml"), "OS3.0.309.0.WOBCNXM"),
            (include_str!("../../../devices/xuanyuan.toml"), "OS3.0.314.0.WOACNXM"),
            (include_str!("../../../devices/byron.toml"), "OS3.0.310.0.WAFCNXM"),
            (include_str!("../../../devices/zorn.toml"), "OS3.0.309.0.WOKCNXM"),
            (include_str!("../../../devices/miro.toml"), "OS3.0.305.0.WOMCNXM"),
            (include_str!("../../../devices/annibale.toml"), "OS3.0.307.0.WPKCNXM"),
            (include_str!("../../../devices/warsaw.toml"), "OS3.0.309.0.WHPCNXM"),
        ] {
            let stock = DeviceConfig::parse(text).unwrap().stock.expect("a stock build to build on");
            assert_eq!(stock.version, version);
            assert!(stock.package.ends_with(".zip") && stock.package.contains(&format!("/{version}/")), "{}", stock.package);
        }
    }

    #[test]
    fn a_stock_build_is_a_full_package_over_https_and_a_sha_256() {
        let ok = "[device]\ncodename = \"x\"\n[stock]\nversion = \"OS1.0.1.0.XXXCNXM\"\npackage = \"https://d.example/OS1.0.1.0.XXXCNXM/x-ota_full-OS1.0.1.0.XXXCNXM-user-16.0-0123456789.zip\"\n";
        let hash = "faa425b10231a0cfe2d74ff34f344f032ee2d891ea5e9420bf4e67cd86d622a7";
        assert!(DeviceConfig::parse(&format!("{ok}recovery = \"{hash}\"\n")).is_ok());
        assert!(DeviceConfig::parse(&format!("{ok}recovery = \"{}\"\n", hash.to_uppercase())).is_err(), "in lowercase");
        assert!(DeviceConfig::parse(&format!("{ok}recovery = \"{}\"\n", &hash[1..])).is_err(), "too short");
        let plain = ok.replace("https://", "http://");
        assert!(DeviceConfig::parse(&format!("{plain}recovery = \"{hash}\"\n")).is_err(), "over plain HTTP");
        let other = ok.replace("version = \"OS1.0.1.0", "version = \"OS1.0.2.0");
        assert!(DeviceConfig::parse(&format!("{other}recovery = \"{hash}\"\n")).is_err(), "the package of another build");
        assert_eq!(DeviceConfig::parse("[device]\ncodename = \"x\"\n").unwrap().stock, None);
    }

    #[test]
    fn a_phone_only_local_images_of_is_still_a_stock_build() {
        // Cannon's build is known, and its recovery partition as downloaded
        // and hashed by hand; only its full package's address is not, and an
        // address invented to pass a check would send the packer elsewhere.
        let base = "[device]\ncodename = \"x\"\n[stock]\nversion = \"V14.0.6.0.SJECNXM\"\n";
        let hash = "6585fca210a39e462d710d569d3540af8bc6109a83215f5a87155556933efcac";
        let local = DeviceConfig::parse(&format!("{base}recovery = \"{hash}\"\n")).unwrap().stock.unwrap();
        assert_eq!((local.version.as_str(), local.package.as_str()), ("V14.0.6.0.SJECNXM", ""), "the package the recovery is made on is unnamed");
        // A version is the build's own name: the packer compares the image it
        // is handed against the hash, so an unnamed package leaves the version
        // as the only thing saying which build this recovery is made on.
        assert!(
            DeviceConfig::parse("[device]\ncodename = \"x\"\n[stock]\nversion = \"\"\nrecovery = \"{hash}\"\n").is_err(),
            "a stock build names the version it is of"
        );
        assert!(
            DeviceConfig::parse(&format!("{base}recovery = \"{}\"\n", hash.to_uppercase())).is_err(),
            "an unnamed package is no reason to relax the hash"
        );
    }

    #[test]
    fn the_firmware_partition_is_named_plainly() {
        let base = "[device]\ncodename = \"x\"\n[firmware]\n";
        assert!(DeviceConfig::parse(&format!("{base}partition = \"modem\"\n")).is_ok());
        assert!(DeviceConfig::parse(&format!("{base}partition = \"by-name/modem\"\n")).is_err());
        assert!(DeviceConfig::parse(&format!("{base}partition = \"\"\n")).is_err());
    }

    #[test]
    fn a_partition_mounted_as_the_phone_mounts_it_is_named_plainly() {
        let with = |name: &str| DeviceConfig::parse(&format!("[device]\ncodename = \"x\"\n[partitions]\nmounted = [\"{name}\"]\n"));
        assert_eq!(with("persist").unwrap().partitions.mounted, ["persist"]);
        assert!(with("by-name/persist").is_err());
        assert!(with("").is_err());
        assert!(DeviceConfig::parse("[device]\ncodename = \"x\"\n").unwrap().partitions.mounted.is_empty(), "a phone may need none");
    }

    #[test]
    fn parses_ishtar() {
        let cfg = DeviceConfig::parse(include_str!("../../../devices/ishtar.toml")).unwrap();
        assert_eq!(cfg.device.codename, "ishtar");
        assert_eq!((cfg.display.width, cfg.display.height, cfg.display.density), (1440, 3200, 560));
        assert_eq!(cfg.modules.load, ["fts_touch_spi"]);
        assert!(cfg.touch.writes.is_empty(), "its own touch processing runs");
        let [touch_owners] = &cfg.owners[..] else { panic!("one run of the touch layer's files") };
        assert_eq!((touch_owners.user.as_str(), touch_owners.group.as_str(), touch_owners.mode), ("system", "system", 0o664));
        assert!(
            touch_owners.paths.iter().any(|p| p == "/dev/xiaomi-touch"),
            "the touch processing, run as system, opens the touch layer's node"
        );
        assert!(cfg.firmware.is_none(), "its recovery mounts the modem partition itself");
        let paths: Vec<&str> = cfg.services.iter().map(|s| s.path.as_str()).collect();
        assert_eq!(paths, ["/odm/bin/touch_report", "/odm/bin/touchsensor"], "the touch processing: the programs that use the phone's keys are read from the phone's own partitions");
        assert_eq!(cfg.services[1].libraries, ["/odm/lib64", "/system/lib64"]);
        for s in &cfg.services {
            assert_eq!((s.ready_property.as_ref(), s.ready_service.as_ref(), s.ready_hardware_service.as_ref()), (None, None, None), "the touch programs are ready as soon as they run");
        }
        assert_eq!(cfg.backup.efs, ["modemst1", "modemst2", "fsg", "fsc", "persist"]);
        assert!(cfg.backup.data_skipped.contains(&"vendor/tzstorage".to_string()));
    }

    #[test]
    fn parses_cannon() {
        // The packer reaches the same configuration through `load`, reading
        // it from the folder it sits in: parsing text read into memory does
        // not prove a host that reads paths differently from the phone takes
        // the file the same way, which is what failed on a Windows host.
        let text = include_str!("../../../devices/cannon.toml");
        let cfg = DeviceConfig::parse(text).unwrap();
        let loaded = DeviceConfig::load(Path::new(env!("CARGO_MANIFEST_DIR")).join("../../devices/cannon.toml")).unwrap();
        assert_eq!(loaded.device.codename, cfg.device.codename, "the file and its text are read alike");
        assert!(!cfg.device.ab, "one of each partition, no slot the table's paths are of");
        assert_eq!(cfg.device.os_version_prop, "ro.build.version.incremental", "its MIUI version property is empty");
        assert_eq!((cfg.display.width, cfg.display.height, cfg.display.density), (1080, 2340, 440));
        assert_eq!(cfg.modules.sources, ["vendor"], "the vendor partition is the only module source this phone has");
        assert!(cfg.modules.load.is_empty(), "its touchscreen driver is built into the kernel");
        assert!(cfg.touch.writes.is_empty(), "its controller reports positions itself");
        assert_eq!(cfg.block.fstab_files, ["/vendor/etc/fstab.mt6853", "/vendor/etc/fstab.emmc"], "its table is named after its SoC, not its maker's chipset vendor");
        assert_eq!(cfg.stock.as_ref().map(|s| (s.version.as_str(), s.package.as_str())), Some(("V14.0.6.0.SJECNXM", "")), "the build is known and its recovery hashed; its package's address is not");
        assert_eq!(cfg.backup.efs, ["nvram", "protect1", "protect2", "nvcfg", "nvdata"]);
        assert!(cfg.device.decrypt_on_boot, "its data partition opens itself");
        assert!(!cfg.device.reboot_targets.iter().any(|t| t == "edl"), "no EDL on a MediaTek phone");
        assert_eq!(cfg.device.reboot_targets, ["system", "recovery", "fastboot", "bootloader", "off"]);
        assert_eq!(cfg.update.expect("the Chinese system's update server is the same as the Qualcomm phones' here").server, "https://update.miui.com/updates/miotaV3.php");
        // What is deliberately left out, checked so that adding a guess to
        // the file shows up here instead of passing unnoticed.
        assert_eq!(cfg.firmware, None, "no modem partition to mount");
        assert_eq!(
            cfg.haptics.map(|h| h.leds),
            Some(Some("/sys/class/leds/vibrator".into())),
            "its motor runs through the LED class, which takes no force-feedback events"
        );
        assert_eq!(cfg.usb.map(|usb| usb.longest_request), Some(65532), "its USB controller takes no longer a request");
        assert_eq!(
            cfg.services.iter().map(|s| s.path.as_str()).collect::<Vec<_>>(),
            [
                "/system_root/system/bin/hwservicemanager",
                "/vendor/bin/teei_daemon",
                "/vendor/bin/hw/android.hardware.keymaster@4.1-service.beanpod",
                "/vendor/bin/hw/android.hardware.gatekeeper@1.0-service",
            ],
            "the chain measured on the phone: its directory of hardware services, its trusted environment's daemon, and the two services reached through it"
        );
        assert_eq!(cfg.services[0].ready_property.as_deref(), Some("hwservicemanager.ready"));
        assert_eq!(cfg.services[2].ready_hardware_service.as_deref(), Some("android.hardware.keymaster@4.1::IKeymasterDevice/default"));
        assert!(
            cfg.services[2].registers.is_empty(),
            "the 4.0 interface the same program answers for is HIDL's, and `registers` names services of the newer kind for the framework's directory"
        );
        assert!(cfg.partitions.mounted.is_empty(), "no additional filesystem is mounted");
        assert_eq!(cfg.owners.len(), 3, "the TEE nodes are handed to the services' accounts");
        assert_eq!(cfg.owners[0].paths, ["/dev/ut_keymaster"]);
    }

    #[test]
    fn cannon_brings_its_wlan_up_in_stages() {
        let cfg = DeviceConfig::parse(include_str!("../../../devices/cannon.toml")).unwrap();
        let wlan = cfg.wlan.expect("cannon brings its WLAN up");
        assert_eq!(wlan.modules, ["wmt_drv", "connfem"], "the connectivity chip's core loads first");
        assert_eq!(wlan.readies.as_ref().map(|r| r.path.as_str()), Some("/vendor/bin/wmt_loader"), "and is readied before the WLAN's own modules load");
        assert_eq!(wlan.driver, ["wmt_chrdev_wifi", "wlan_drv_gen4m"]);
        assert_eq!(
            wlan.programs.iter().map(|p| (p.path.as_str(), p.user.as_deref())).collect::<Vec<_>>(),
            [("/vendor/bin/wmt_launcher", None), ("/vendor/bin/wlan_assistant", Some("wifi"))],
            "the launcher and the assistant keep running from then on, the launcher as root: the chip's node is root's alone"
        );
        assert_eq!(wlan.mounts, [Mount { partition: "nvdata".into(), at: "/mnt/vendor/nvdata".into() }], "the assistant reads the chip's settings from there");
        assert_eq!(wlan.nodes, [Owners { user: "wifi".into(), group: "wifi".into(), mode: 0o660, paths: vec!["/dev/wmtWifi".into()] }], "as the account the phone gives the node to");
        assert_eq!(wlan.settings, Some(Property { property: "vendor.mtk.nvram.ready".into(), value: "1".into() }), "and says so once it has written them");
        assert_eq!(wlan.writes, [Write { path: "/dev/wmtWifi".into(), value: "1on".into() }]);
        assert!(wlan.attempts > 1, "the switch-on is made more than once");
    }

    #[test]
    fn a_phone_that_says_nothing_of_them_is_switched_on_once_and_mounts_nothing() {
        let base = "[device]\ncodename = \"x\"\n[wlan]\nmodules = []\ninterface = \"wlan0\"\n\
                    supplicant = \"/vendor/bin/hw/wpa_supplicant\"\nservice = \"s\"\nprobe = \"http://x/generate_204\"\n";
        let cfg = DeviceConfig::parse(base).unwrap();
        let wlan = cfg.wlan.expect("the section is there");
        assert_eq!(wlan.attempts, 1, "one try");
        assert!(wlan.readies.is_none() && wlan.driver.is_empty() && wlan.programs.is_empty(), "the modules it names are the whole driver");
        assert!(wlan.mounts.is_empty() && wlan.nodes.is_empty() && wlan.settings.is_none(), "nothing to mount, hand over or wait for");
        assert!(DeviceConfig::parse(&format!("{base}attempts = 0\n")).is_err(), "no tries at all is not a number of tries");
        let staged = DeviceConfig::parse(&format!( "{base}readies = {{ path = \"/vendor/bin/a\" }}\nattempts = 2\n")).unwrap();
        let staged = staged.wlan.unwrap();
        assert_eq!((staged.attempts, staged.readies.as_ref().map(|r| r.oneshot)), (2, Some(false)), "it is run once whatever the section says");
    }

    #[test]
    fn a_phone_that_names_no_table_is_read_where_a_qualcomm_phone_keeps_its_own() {
        // The fallback is what the two Qualcomm phones here have always read;
        // a configuration that leaves the section out must not change that.
        for text in [
            include_str!("../../../devices/nezha.toml"),
            include_str!("../../../devices/ishtar.toml"),
        ] {
            let cfg = DeviceConfig::parse(text).unwrap();
            assert!(cfg.block.fstab_files.is_empty(), "{} names no table", cfg.device.codename);
        }
        let stock = DeviceConfig::parse(include_str!("../../../devices/nezha.toml")).unwrap().stock.unwrap();
        assert!(stock.package.starts_with("https://"), "a phone with a measured package keeps its address");
    }

    #[test]
    fn the_phone_is_read_from_a_configuration_this_build_cannot_read_whole() {
        assert_eq!(codename(include_str!("../../../devices/ishtar.toml")).unwrap(), "ishtar");
        let later = "[device]\ncodename = \"x\"\nab = \"no longer a switch\"\n[display]\nwidth = \"wide\"\n[aurora]\nnew = 1\n";
        assert!(DeviceConfig::parse(later).is_err());
        assert_eq!(codename(later).unwrap(), "x");
        assert!(codename("[display]\nwidth = 1440\n").is_err(), "a configuration that names no phone");
    }

    #[test]
    fn what_a_backup_takes_in_is_named_plainly() {
        let base = "[device]\ncodename = \"x\"\n";
        assert!(DeviceConfig::parse(&format!("{base}[backup]\nefs = [\"by-name/fsg\"]\n")).is_err());
        assert!(DeviceConfig::parse(&format!("{base}[backup]\ndata_skipped = [\"/data/vendor\"]\n")).is_err());
        assert!(DeviceConfig::parse(&format!("{base}[backup]\ndata_skipped = [\"vendor/../system\"]\n")).is_err());
        assert!(DeviceConfig::parse(&format!("{base}[backup]\ndata_skipped = [\"vendor_de/*/fpdata\"]\n")).is_ok());
    }

    #[test]
    fn the_phones_own_logs_are_folders_inside_the_data_partition() {
        let cfg = DeviceConfig::parse(include_str!("../../../devices/ishtar.toml")).unwrap();
        assert!(cfg.wipe.logs.contains(&"/data/vendor/diag".to_string()));
        assert!(DeviceConfig::parse("[device]\ncodename = \"x\"\n").unwrap().wipe.logs.is_empty(), "a phone may have none");
        for bad in ["/data", "/data/", "/metadata/logs", "data/log", "/data/../system"] {
            let text = format!("[device]\ncodename = \"x\"\n[wipe]\nlogs = [\"{bad}\"]\n");
            assert!(DeviceConfig::parse(&text).is_err(), "{bad} is refused");
        }
    }

    #[test]
    fn ishtar_brings_its_wlan_up_from_its_own_partitions() {
        let cfg = DeviceConfig::parse(include_str!("../../../devices/ishtar.toml")).unwrap();
        let wlan = cfg.wlan.expect("the 13 Ultra's WLAN is described");
        assert_eq!(wlan.modules, ["qca_cld3_kiwi_v2"]);
        assert_eq!(wlan.writes, [Write { path: "/sys/kernel/cnss/fs_ready".into(), value: "1".into() }]);
        assert_eq!(wlan.firmware[0].partition, None);
        assert_eq!(wlan.firmware[1].partition.as_deref(), Some("persist"));
        assert_eq!(wlan.firmware[1].path, "kiwi_v2/wlan_mac.bin");
        assert_eq!(wlan.interface, "wlan0");
        assert_eq!(wlan.service, "android.hardware.wifi.supplicant.ISupplicant/default");
        assert_eq!(wlan.probe, "http://connect.rom.miui.com/generate_204");
        assert_eq!(cfg.update.expect("its update server is known").server, "https://update.miui.com/updates/miotaV3.php");
    }

    #[test]
    fn nezha_brings_its_wlan_up_from_its_own_partitions() {
        let cfg = DeviceConfig::parse(include_str!("../../../devices/nezha.toml")).unwrap();
        assert!(cfg.modules.sources.iter().any(|s| s == "system_dlkm"), "the kernel's own modules are a source");
        let wlan = cfg.wlan.expect("the 17 Ultra's WLAN is described");
        assert_eq!(wlan.modules, ["rfkill", "qca_cld3_peach_v2"]);
        assert_eq!(wlan.writes, [Write { path: "/sys/kernel/cnss/fs_ready".into(), value: "1".into() }]);
        assert!(wlan.firmware.is_empty(), "the vendor's own links reach its settings and persist's MAC address");
        assert_eq!(wlan.libraries, ["/system/lib64", "/vendor/lib64"], "the recovery's own libraries come first");
        assert_eq!(wlan.probe, "http://connect.rom.miui.com/generate_204", "as the stock system asks it");
        assert_eq!(cfg.update.expect("its update server is known").server, "https://update.miui.com/updates/miotaV3.php");
    }

    #[test]
    fn a_wlan_is_probed_over_plain_http() {
        let base = "[device]\ncodename = \"x\"\n[wlan]\nmodules = []\ninterface = \"wlan0\"\nsupplicant = \"/s\"\nservice = \"a/b\"\n";
        assert!(DeviceConfig::parse(&format!("{base}probe = \"http://connect.rom.miui.com/generate_204\"\n")).is_ok());
        assert!(DeviceConfig::parse(&format!("{base}probe = \"https://connect.rom.miui.com/generate_204\"\n")).is_err(), "a login cannot answer in its stead");
        assert!(DeviceConfig::parse(base).is_err(), "a WLAN says how it is probed");
    }

    #[test]
    fn firmware_is_named_from_the_loaders_folders_and_found_plainly() {
        let base = "[device]\ncodename = \"x\"\n[wlan]\nmodules = []\ninterface = \"wlan0\"\nsupplicant = \"/s\"\nservice = \"a/b\"\nprobe = \"http://p/\"\n";
        let with = |file: &str| DeviceConfig::parse(&format!("{base}firmware = [{file}]\n"));
        assert!(with("{ name = \"wlan/a.ini\", path = \"/vendor/etc/a.ini\" }").is_ok());
        assert!(with("{ name = \"wlan/mac.bin\", partition = \"persist\", path = \"kiwi/mac.bin\" }").is_ok());
        assert!(with("{ name = \"/etc/firmware/a.ini\", path = \"/vendor/etc/a.ini\" }").is_err());
        assert!(with("{ name = \"../a.ini\", path = \"/vendor/etc/a.ini\" }").is_err());
        assert!(with("{ name = \"a.ini\", path = \"vendor/etc/a.ini\" }").is_err());
        assert!(with("{ name = \"mac.bin\", partition = \"persist\", path = \"/kiwi/mac.bin\" }").is_err());
        assert!(with("{ name = \"mac.bin\", partition = \"by-name/persist\", path = \"mac.bin\" }").is_err());
        let file = |file: &str| with(file).unwrap().wlan.unwrap().firmware.remove(0);
        assert!(!file("{ name = \"wlan/a.ini\", path = \"/vendor/etc/a.ini\" }").optional, "a phone has each file unless it is said it may not");
        assert!(file("{ name = \"wlan/mac.bin\", partition = \"persist\", path = \"kiwi/mac.bin\", optional = true }").optional);
    }

    #[test]
    fn socrates_brings_its_wlan_up_without_a_mac_address_in_persist() {
        let cfg = DeviceConfig::parse(include_str!("../../../devices/socrates.toml")).unwrap();
        let ishtar = DeviceConfig::parse(include_str!("../../../devices/ishtar.toml")).unwrap().wlan.unwrap();
        let wlan = cfg.wlan.expect("the K60 Pro's WLAN is described");
        let [settings, address] = &wlan.firmware[..] else { panic!("its settings and its MAC address") };
        assert!(!settings.optional, "the driver does not start without its settings");
        assert_eq!((address.partition.as_deref(), address.path.as_str(), address.optional), (Some("persist"), "kiwi_v2/wlan_mac.bin", true));
        let required = Wlan { firmware: vec![settings.clone(), Firmware { optional: false, ..address.clone() }], ..wlan.clone() };
        assert_eq!(required, ishtar, "the 13 Ultra's chip, driven the same");
        assert_eq!(cfg.update.expect("its update server is known").server, "https://update.miui.com/updates/miotaV3.php");
    }

    #[test]
    fn services_use_the_partitions_they_run_from() {
        let cfg = DeviceConfig::parse(include_str!("../../../devices/ishtar.toml")).unwrap();
        let [report, sensor] = &cfg.services[..] else { panic!("ishtar keeps its two touch programs running") };
        assert!(report.uses(Path::new("/odm")));
        assert!(sensor.uses(Path::new("/odm")));
        assert!(!report.uses(Path::new("/odm_dlkm")), "a longer name is another partition");
        assert!(!sensor.uses(Path::new("/mnt/system")), "its /system/lib64 is the recovery's own");
        assert!(!report.uses(Path::new("/vendor")));
        let nezha = DeviceConfig::parse(include_str!("../../../devices/nezha.toml")).unwrap();
        assert!(nezha.services[0].uses(Path::new("/vendor")), "its shell and its libraries are the vendor partition's");
    }
}
