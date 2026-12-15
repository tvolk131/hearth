//! Managed host observations. Only the pinned node and pool enter command arguments.
use std::{
    path::Path,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use serde_json::{Map, Value, json};
use tokio::time::timeout;

use super::super::{
    valid_label,
    worker::{BoundedReads, ReadCommands},
};

const MAX_INVENTORY: usize = 160 * 1024;
const MAX_DATASETS: usize = 2048;
const MAX_VMS: usize = 4096;
const PROPERTIES: [&str; 14] = [
    "name",
    "type",
    "guid",
    "used",
    "available",
    "quota",
    "reservation",
    "refreservation",
    "volsize",
    "usedbydataset",
    "usedbysnapshots",
    "usedbychildren",
    "usedbyrefreservation",
    "origin",
];

pub(in crate::control::host) async fn collect(
    node: &str,
    pool: &str,
    budget: Duration,
) -> Result<Value> {
    // lsblk and pvesh also return records and fields omitted from the inventory.
    let mut commands = BoundedReads {
        budget: Duration::from_secs(30),
        max_output: 2 * 1024 * 1024,
    };
    collect_with(&mut commands, node, pool, Path::new("/sys"), budget).await
}

async fn collect_with(
    commands: &mut impl ReadCommands,
    node: &str,
    pool: &str,
    sysfs: &Path,
    budget: Duration,
) -> Result<Value> {
    ensure!(
        valid_label(node, 63) && valid_label(pool, 32),
        "invalid managed inventory node or pool"
    );
    timeout(budget, snapshot(commands, node, pool, sysfs))
        .await
        .context("host inventory timed out; no changes were requested")?
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct Cpu {
    model: Option<String>,
    cpus: u64,
    sockets: u64,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct Memory {
    total: u64,
    used: u64,
}

#[derive(Deserialize)]
struct Status {
    #[serde(default)]
    cpuinfo: Cpu,
    #[serde(default)]
    memory: Memory,
    #[serde(default)]
    uptime: u64,
    pveversion: Option<String>,
}

async fn snapshot(
    commands: &mut impl ReadCommands,
    node: &str,
    pool: &str,
    sysfs: &Path,
) -> Result<Value> {
    let status = commands
        .run(
            "pvesh",
            &[
                "get",
                &format!("/nodes/{node}/status"),
                "--output-format",
                "json",
            ],
        )
        .await?;
    let status: Status = serde_json::from_str(&status).context("invalid node status")?;
    let devices = commands
        .run(
            "lsblk",
            &[
                "--json",
                "--bytes",
                "--output",
                "NAME,PATH,TYPE,SIZE,MODEL,SERIAL,ROTA,FSTYPE,MOUNTPOINTS",
            ],
        )
        .await?;
    let disks = physical_disks(&devices, sysfs).await?;
    let capacities = commands
        .run("zpool", &["list", "-Hp", "-o", "size,alloc,free", pool])
        .await?;
    let [size, allocated, free] = pool_bytes(&capacities)?;
    let rows = commands
        .run(
            "zfs",
            &[
                "list",
                "-Hp",
                "-r",
                "-t",
                "filesystem,volume",
                "-o",
                &PROPERTIES.join(","),
                pool,
            ],
        )
        .await?;
    let datasets = datasets(&rows)?;
    let vms = commands
        .run(
            "pvesh",
            &[
                "get",
                &format!("/nodes/{node}/qemu"),
                "--output-format",
                "json",
            ],
        )
        .await?;
    let vms = vm_summaries(&vms)?;
    let captured_at = utc_timestamp(SystemTime::now())?;
    let topology = commands.run("zpool", &["status", "-P", pool]).await?;

    let mut inventory = json!({
        "schema": 1, "node": node, "captured_at": captured_at,
        "cpu_model": status.cpuinfo.model.as_deref().unwrap_or("Unknown"),
        "logical_cpus": status.cpuinfo.cpus, "cpu_sockets": status.cpuinfo.sockets,
        "memory_total_bytes": status.memory.total, "memory_used_bytes": status.memory.used,
        "uptime_seconds": status.uptime,
        "pve_version": status.pveversion.as_deref().unwrap_or("Unknown"),
        "pool_size_bytes": size, "pool_allocated_bytes": allocated, "pool_free_bytes": free,
    });
    inventory["block_devices"] = Value::Array(disks);
    inventory["datasets"] = Value::Array(datasets);
    inventory["vms"] = Value::Array(vms);
    inventory["zpool_topology"] = Value::String(topology);
    // Bound the actual wire representation, including JSON escaping, before
    // the helper adds its managed resource checks and response envelope.
    serde_json::to_writer(&mut vec![0; MAX_INVENTORY][..], &inventory)
        .context("host inventory exceeds 160 KiB")?;
    Ok(inventory)
}

async fn physical_disks(output: &str, sysfs: &Path) -> Result<Vec<Value>> {
    #[derive(Deserialize)]
    struct Devices {
        #[serde(default)]
        blockdevices: Vec<Value>,
    }
    let devices: Devices = serde_json::from_str(output).context("invalid lsblk response")?;
    let mut disks = Vec::new();
    for disk in devices.blockdevices {
        if disk["type"].as_str().context("missing block device type")? != "disk" {
            continue;
        }
        // Never open a reported /dev path. Resolve only a single block name
        // through the kernel's class symlink, and exclude virtual devices.
        let name = disk["name"].as_str().context("missing block device name")?;
        ensure!(
            !matches!(name, "" | "." | "..") && !name.contains(['/', '\0']),
            "invalid block device name"
        );
        let target = tokio::fs::canonicalize(sysfs.join("class/block").join(name))
            .await
            .context("could not resolve block device in sysfs")?;
        ensure!(
            target.starts_with(sysfs.join("devices")),
            "unexpected sysfs block device path"
        );
        if !target.starts_with(sysfs.join("devices/virtual")) {
            disks.push(disk);
        }
    }
    Ok(disks)
}

fn pool_bytes(output: &str) -> Result<[u64; 3]> {
    let mut fields = output.trim_end_matches(['\r', '\n']).split('\t');
    let mut next = || {
        fields
            .next()
            .context("missing pool size")?
            .parse()
            .context("invalid pool size")
    };
    let sizes = [next()?, next()?, next()?];
    ensure!(fields.next().is_none(), "unexpected pool size columns");
    Ok(sizes)
}

fn datasets(output: &str) -> Result<Vec<Value>> {
    let mut datasets = Vec::new();
    for row in output.lines() {
        ensure!(datasets.len() < MAX_DATASETS, "too many ZFS datasets");
        let fields = row.splitn(PROPERTIES.len() + 1, '\t').collect::<Vec<_>>();
        ensure!(
            fields.len() == PROPERTIES.len(),
            "invalid ZFS dataset columns"
        );
        let record = PROPERTIES
            .into_iter()
            .zip(fields)
            .map(|(key, value)| (key.into(), Value::from(value)))
            .collect();
        datasets.push(Value::Object(record));
    }
    Ok(datasets)
}

fn vm_summaries(output: &str) -> Result<Vec<Value>> {
    let vms: Vec<Map<String, Value>> = serde_json::from_str(output).context("invalid VM list")?;
    ensure!(vms.len() <= MAX_VMS, "too many VMs");
    Ok(vms
        .into_iter()
        .map(|mut vm| {
            let summary = ["vmid", "name", "status", "mem", "maxmem", "cpus", "uptime"]
                .into_iter()
                .map(|key| (key.into(), vm.remove(key).unwrap_or(Value::Null)))
                .collect();
            Value::Object(summary)
        })
        .collect())
}

fn utc_timestamp(now: SystemTime) -> Result<String> {
    let elapsed = now.duration_since(UNIX_EPOCH)?;
    let seconds = elapsed.as_secs().try_into()?;
    let mut utc = std::mem::MaybeUninit::<libc::tm>::uninit();
    // SAFETY: gmtime_r writes into caller-owned storage, initialized on success.
    let utc = unsafe {
        ensure!(
            !libc::gmtime_r(&seconds, utc.as_mut_ptr()).is_null(),
            "invalid inventory time"
        );
        utc.assume_init()
    };
    let micros = elapsed.subsec_micros();
    let fraction = if micros == 0 {
        String::new()
    } else {
        format!(".{micros:06}")
    };
    Ok(format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}{fraction}+00:00",
        utc.tm_year + 1900,
        utc.tm_mon + 1,
        utc.tm_mday,
        utc.tm_hour,
        utc.tm_min,
        utc.tm_sec,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{collections::VecDeque, fs, os::unix::fs::symlink};

    const BUDGET: Duration = Duration::from_secs(10);
    const ROW: &str =
        "tank/vm-101\tvolume\t18446744073709551615\t3\t17\t-\t0\t0\t8\t1\t2\t0\t0\t-\n";

    #[derive(Default)]
    struct Replay {
        replies: VecDeque<String>,
        trace: Vec<Vec<String>>,
    }

    impl Replay {
        fn new<const N: usize>(replies: [&str; N]) -> Self {
            Self {
                replies: replies.map(String::from).into(),
                trace: Vec::new(),
            }
        }
    }

    impl ReadCommands for Replay {
        async fn run(&mut self, program: &'static str, args: &[&str]) -> Result<String> {
            let mut call = vec![program.to_string()];
            call.extend(args.iter().map(|arg| arg.to_string()));
            self.trace.push(call);
            self.replies.pop_front().context("command failed")
        }
    }

    #[tokio::test]
    async fn inventory_matches_schema_and_only_reads_the_pinned_node_and_pool() {
        let dir = tempfile::tempdir().unwrap();
        let sysfs = dir.path().canonicalize().unwrap();
        fs::create_dir_all(sysfs.join("class/block")).unwrap();
        for (name, bus) in [("sda", "pci"), ("zd0", "virtual")] {
            let path = sysfs.join(format!("devices/{bus}/block/{name}"));
            fs::create_dir_all(&path).unwrap();
            symlink(path, sysfs.join("class/block").join(name)).unwrap();
        }

        let mut replay = Replay::new([
            r#"{"cpuinfo":{"model":"CPU","cpus":8,"sockets":2},"memory":{"total":4294967296,"used":451},"uptime":78,"pveversion":"pve-manager/9","extra":"drop"}"#,
            r#"{"blockdevices":[
                {"name":"sda","path":"/dev/sda","type":"disk","size":9876543210,"serial":null,"rota":false,"children":[{"name":"sda1","type":"part","mountpoints":[null]}]},
                {"name":"zd0","path":"/dev/zd0","type":"disk"},
                {"type":"loop"}]}"#,
            "20\t3\t17\n",
            ROW,
            r#"[{"vmid":101,"name":"test","status":"running","mem":4,"maxmem":8,"cpus":2,"uptime":12,"extra":"drop"},{"vmid":102}]"#,
            "pool: tank\n  /dev/sda1\n",
        ]);
        let result = collect_with(&mut replay, "pve-1", "tank", &sysfs, BUDGET)
            .await
            .unwrap();
        assert!(replay.replies.is_empty());
        assert_eq!(
            replay.trace,
            [
                vec![
                    "pvesh",
                    "get",
                    "/nodes/pve-1/status",
                    "--output-format",
                    "json"
                ],
                vec![
                    "lsblk",
                    "--json",
                    "--bytes",
                    "--output",
                    "NAME,PATH,TYPE,SIZE,MODEL,SERIAL,ROTA,FSTYPE,MOUNTPOINTS"
                ],
                vec!["zpool", "list", "-Hp", "-o", "size,alloc,free", "tank"],
                vec![
                    "zfs",
                    "list",
                    "-Hp",
                    "-r",
                    "-t",
                    "filesystem,volume",
                    "-o",
                    "name,type,guid,used,available,quota,reservation,refreservation,volsize,usedbydataset,usedbysnapshots,usedbychildren,usedbyrefreservation,origin",
                    "tank"
                ],
                vec![
                    "pvesh",
                    "get",
                    "/nodes/pve-1/qemu",
                    "--output-format",
                    "json"
                ],
                vec!["zpool", "status", "-P", "tank"],
            ]
        );
        let captured_at = result["captured_at"].as_str().unwrap();
        assert!(captured_at.ends_with("+00:00"));
        assert_eq!(
            result,
            json!({
                "schema":1, "node":"pve-1", "captured_at":captured_at,
                "cpu_model":"CPU", "logical_cpus":8, "cpu_sockets":2,
                "memory_total_bytes":4294967296_u64, "memory_used_bytes":451,
                "uptime_seconds":78, "pve_version":"pve-manager/9",
                "block_devices":[{
                    "name":"sda", "path":"/dev/sda", "type":"disk", "size":9876543210_u64,
                    "serial":null, "rota":false,
                    "children":[{"name":"sda1","type":"part","mountpoints":[null]}]
                }],
                "pool_size_bytes":20, "pool_allocated_bytes":3, "pool_free_bytes":17,
                "zpool_topology":"pool: tank\n  /dev/sda1\n",
                "datasets":[{
                    "name":"tank/vm-101","type":"volume","guid":"18446744073709551615",
                    "used":"3","available":"17","quota":"-","reservation":"0",
                    "refreservation":"0","volsize":"8","usedbydataset":"1",
                    "usedbysnapshots":"2","usedbychildren":"0","usedbyrefreservation":"0","origin":"-"
                }],
                "vms":[
                    {"vmid":101,"name":"test","status":"running","mem":4,"maxmem":8,"cpus":2,"uptime":12},
                    {"vmid":102,"name":null,"status":null,"mem":null,"maxmem":null,"cpus":null,"uptime":null}
                ],
            })
        );
    }

    #[tokio::test]
    async fn missing_fields_default_and_escaped_output_is_bounded() {
        let mut replay = Replay::new(["{}", "{}", "1\t0\t1", "", "[]", ""]);
        let mut oversized = Replay::new([
            "{}",
            "{}",
            "1\t0\t1",
            "",
            "[]",
            &"\n".repeat(MAX_INVENTORY / 2),
        ]);
        let sysfs = tempfile::tempdir().unwrap();
        let result = collect_with(&mut replay, "pve1", "rpool", sysfs.path(), BUDGET)
            .await
            .unwrap();
        assert_eq!(result["cpu_model"], "Unknown");
        assert_eq!(result["pve_version"], "Unknown");
        for key in [
            "logical_cpus",
            "cpu_sockets",
            "memory_total_bytes",
            "memory_used_bytes",
            "uptime_seconds",
        ] {
            assert_eq!(result[key], 0);
        }
        for key in ["block_devices", "datasets", "vms"] {
            assert_eq!(result[key], json!([]));
        }
        let error = collect_with(&mut oversized, "pve1", "rpool", sysfs.path(), BUDGET)
            .await
            .unwrap_err();
        assert!(error.to_string().contains("exceeds 160 KiB"));
    }

    #[tokio::test]
    async fn invalid_bindings_cannot_start_a_command_and_command_failure_stops_the_trace() {
        let sysfs = tempfile::tempdir().unwrap();
        let mut replay = Replay::new(["{}"]);
        for (node, pool) in [
            ("", "tank"),
            ("../x", "tank"),
            ("pve1", "-x"),
            ("pve1", "tank/data"),
        ] {
            assert!(
                collect_with(&mut replay, node, pool, sysfs.path(), BUDGET)
                    .await
                    .is_err()
            );
        }
        assert!(replay.trace.is_empty());
        let error = collect_with(&mut replay, "pve1", "tank", sysfs.path(), BUDGET)
            .await
            .unwrap_err();
        assert_eq!(error.to_string(), "command failed");
        assert_eq!(replay.trace.len(), 2);
    }

    #[tokio::test]
    async fn global_deadline_stops_a_stalled_inventory() {
        struct Stalled;
        impl ReadCommands for Stalled {
            async fn run(&mut self, _: &'static str, _: &[&str]) -> Result<String> {
                std::future::pending().await
            }
        }
        let sysfs = tempfile::tempdir().unwrap();
        let error = collect_with(&mut Stalled, "pve1", "tank", sysfs.path(), Duration::ZERO)
            .await
            .unwrap_err();
        assert!(error.to_string().contains("host inventory timed out"));
    }

    #[tokio::test]
    async fn block_names_must_resolve_inside_sysfs_devices() {
        let dir = tempfile::tempdir().unwrap();
        let sysfs = dir.path().canonicalize().unwrap();
        fs::create_dir_all(sysfs.join("class/block")).unwrap();
        symlink(&sysfs, sysfs.join("class/block/escape")).unwrap();
        for name in ["", ".", "..", "../escape", "/dev/sda", "escape", "missing"] {
            let output = json!({"blockdevices":[{"type":"disk","name":name}]}).to_string();
            assert!(physical_disks(&output, &sysfs).await.is_err(), "{name}");
        }
    }

    #[test]
    fn rejects_malformed_tables_and_enforces_record_counts() {
        for bad in ["", "1\t2", "1\t2\t3\t4", "1\t2\t-1", "1\t2\t3\n4\t5\t6"] {
            assert!(pool_bytes(bad).is_err());
        }
        assert!(datasets("one\ttwo").is_err());
        assert!(datasets(&format!("extra\t{ROW}")).is_err());
        assert_eq!(
            datasets(&ROW.repeat(MAX_DATASETS)).unwrap().len(),
            MAX_DATASETS
        );
        assert!(datasets(&ROW.repeat(MAX_DATASETS + 1)).is_err());
        assert!(vm_summaries("[42]").is_err());
        let vms = |count| format!("[{}]", vec!["{}"; count].join(","));
        assert_eq!(vm_summaries(&vms(MAX_VMS)).unwrap().len(), MAX_VMS);
        assert!(vm_summaries(&vms(MAX_VMS + 1)).is_err());
    }

    #[test]
    fn captured_at_uses_utc_and_optional_six_digit_fractions() {
        assert_eq!(
            utc_timestamp(UNIX_EPOCH).unwrap(),
            "1970-01-01T00:00:00+00:00"
        );
        let time = UNIX_EPOCH + Duration::new(951_782_400, 123_999);
        assert_eq!(
            utc_timestamp(time).unwrap(),
            "2000-02-29T00:00:00.000123+00:00"
        );
    }
}
