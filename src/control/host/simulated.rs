//! Durable external world used by the simulated helper, including crash injection.

use super::*;

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum FaultPoint {
    BeforeEffect,
    AfterEffect,
    AfterReceipt,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Fault {
    pub step: Step,
    pub point: FaultPoint,
}

/// A simulated effect command that returns an error. With `applied`, the
/// effect happens first and only its reply is lost (like a timed-out `pvesh`
/// whose task still ran); without it, nothing happens.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct EffectFault {
    pub step: Step,
    pub applied: bool,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct SimulatedVm {
    pub config: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub pending_config: BTreeMap<String, String>,
    pub running: bool,
    pub pid: Option<u64>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct World {
    pub lab_id: String,
    pub hostname: String,
    pub boot_id: String,
    pub boots: u64,
    pub pool_guid: String,
    pub pool_size_mib: u64,
    pub counter: u64,
    pub datasets: BTreeMap<String, BTreeMap<String, String>>,
    pub storages: BTreeMap<String, BTreeMap<String, String>>,
    pub vms: BTreeMap<u16, SimulatedVm>,
    pub tasks: BTreeMap<String, Value>,
    pub faults: Vec<Fault>,
    pub stall_tasks: bool,
    /// Upcoming simulated API reads that fail transiently.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub api_read_failures: u32,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub effect_faults: Vec<EffectFault>,
}

fn is_zero(value: &u32) -> bool {
    *value == 0
}

impl World {
    pub fn new(environment: &str) -> Self {
        let digest = Sha256::digest(environment.as_bytes());
        let pool_guid =
            u64::from_be_bytes(digest[..8].try_into().expect("eight bytes")).to_string();
        let mut root = BTreeMap::new();
        root.insert("type".into(), "filesystem".into());
        root.insert("guid".into(), pool_guid.clone());
        root.insert("createtxg".into(), "1".into());
        root.insert("org.pve-dev:lab".into(), environment.into());
        Self {
            lab_id: environment.into(),
            hostname: NODE.into(),
            boot_id: "simulated-boot-1".into(),
            boots: 1,
            pool_guid,
            pool_size_mib: 3072,
            counter: 1,
            datasets: BTreeMap::from([(POOL.to_string(), root)]),
            storages: BTreeMap::new(),
            vms: BTreeMap::new(),
            tasks: BTreeMap::new(),
            faults: Vec::new(),
            stall_tasks: false,
            api_read_failures: 0,
            effect_faults: Vec::new(),
        }
    }

    pub fn new_boot(&mut self) {
        self.boots += 1;
        self.boot_id = format!("simulated-boot-{}", self.boots);
        for vm in self.vms.values_mut() {
            vm.running = false;
            vm.pid = None;
        }
        for task in self.tasks.values_mut() {
            if task["status"] == "running" {
                *task = json!({"status": "stopped", "exitstatus": "unexpected status"});
            }
        }
    }

    fn next(&mut self) -> u64 {
        self.counter += 1;
        self.counter
    }

    fn charge(&self, name: &str) -> u64 {
        let properties = &self.datasets[name];
        if properties.get("type").map(String::as_str) == Some("volume") {
            return properties
                .get("refreservation")
                .and_then(|value| value.parse().ok())
                .unwrap_or_default();
        }
        let reservation: u64 = properties
            .get("reservation")
            .and_then(|value| value.parse().ok())
            .unwrap_or_default();
        reservation.max(self.used(name))
    }

    pub(super) fn used(&self, name: &str) -> u64 {
        let prefix = format!("{name}/");
        self.datasets
            .keys()
            .filter(|child| {
                child
                    .strip_prefix(&prefix)
                    .is_some_and(|rest| !rest.contains('/'))
            })
            .map(|child| self.charge(child))
            .sum()
    }

    pub(super) fn available(&self) -> u64 {
        (self.pool_size_mib * MIB).saturating_sub(self.used(POOL))
    }

    pub(super) fn zfs_get(&self, name: &str, keys: &[&str]) -> Result<BTreeMap<String, String>> {
        let properties = self
            .datasets
            .get(name)
            .ok_or_else(|| anyhow!("cannot open '{name}': dataset does not exist"))?;
        Ok(keys
            .iter()
            .map(|key| {
                let value = match *key {
                    "available" if name == POOL => self.available().to_string(),
                    "mounted" => properties
                        .get("mounted")
                        .cloned()
                        .unwrap_or_else(|| "no".into()),
                    "used" => (self.used(name)
                        + properties
                            .get("extra_used")
                            .and_then(|v| v.parse::<u64>().ok())
                            .unwrap_or(0))
                    .to_string(),
                    "quota" | "reservation" | "refreservation" | "usedbydataset" => {
                        properties.get(*key).cloned().unwrap_or_else(|| "0".into())
                    }
                    _ => properties.get(*key).cloned().unwrap_or_else(|| "-".into()),
                };
                (key.to_string(), value)
            })
            .collect())
    }

    pub fn zfs_create(
        &mut self,
        name: &str,
        volume_mib: Option<u64>,
        properties: &[(&str, String)],
    ) -> Result<()> {
        ensure!(
            !self.datasets.contains_key(name),
            "cannot create '{name}': dataset already exists"
        );
        let (parent, _) = name
            .rsplit_once('/')
            .ok_or_else(|| anyhow!("cannot create pool root"))?;
        ensure!(
            self.datasets
                .get(parent)
                .is_some_and(|value| value["type"] == "filesystem"),
            "cannot create '{name}': parent does not exist"
        );
        let mut values: BTreeMap<String, String> = properties
            .iter()
            .map(|(key, value)| (key.to_string(), value.clone()))
            .collect();
        let guid = (10_000_000_000_000 + self.next() * 7919).to_string();
        let createtxg = self.next().to_string();
        values.insert("guid".into(), guid);
        values.insert("createtxg".into(), createtxg);
        match volume_mib {
            Some(size) => {
                values.insert("type".into(), "volume".into());
                values.insert("volsize".into(), (size * MIB).to_string());
                values.insert("refreservation".into(), (size * MIB + MIB).to_string());
            }
            None => {
                values.insert("type".into(), "filesystem".into());
            }
        }
        for key in ["quota", "reservation"] {
            if let Some(value) = values.get(key).cloned() {
                values.insert(key.into(), parse_size(&value)?.to_string());
            }
        }
        self.datasets.insert(name.into(), values);
        let mut ancestor = name;
        while let Some((parent, _)) = ancestor.rsplit_once('/') {
            let quota: u64 = self.datasets[parent]
                .get("quota")
                .and_then(|value| value.parse().ok())
                .unwrap_or_default();
            if quota > 0 && self.used(parent) > quota {
                self.datasets.remove(name);
                bail!("cannot create '{name}': out of space (quota of {parent} exceeded)");
            }
            ancestor = parent;
        }
        if self.used(POOL) > self.pool_size_mib * MIB {
            self.datasets.remove(name);
            bail!("cannot create '{name}': out of space");
        }
        Ok(())
    }

    fn storage_pool(&self, storage: &str) -> Result<String> {
        let entry = self
            .storages
            .get(storage)
            .ok_or_else(|| anyhow!("storage '{storage}' does not exist"))?;
        Ok(entry.get("pool").cloned().unwrap_or_default())
    }

    pub(super) fn api_get(&self, path: &str, query: &[(&str, String)]) -> Result<Value> {
        let parts: Vec<&str> = path.trim_start_matches('/').split('/').collect();
        match parts.as_slice() {
            ["pools"] => Ok(json!([])),
            ["nodes", NODE, "storage", storage, "content"] => {
                let pool = self.storage_pool(storage)?;
                Ok(json!(self.datasets.keys().filter(|name| name.starts_with(&format!("{pool}/"))).collect::<Vec<_>>()))
            }
            ["cluster", "resources"] => Ok(Value::Array(
                self.vms.keys().map(|id| json!({"id": format!("qemu/{id}"), "vmid": id, "type": "qemu", "node": NODE})).collect(),
            )),
            ["storage"] => Ok(json!(self.storages.values().collect::<Vec<_>>())),
            ["storage", id] => Ok(json!(self.storages.get(*id).ok_or_else(|| anyhow!("storage '{id}' does not exist"))?)),
            ["nodes", NODE, "qemu", id, "config"] => {
                let vm = self.vms.get(&id.parse::<u16>()?).ok_or_else(|| anyhow!("Configuration file 'nodes/{NODE}/qemu-server/{id}.conf' does not exist"))?;
                let mut config = vm.config.clone();
                if !query.iter().any(|(key, value)| *key == "current" && value == "1") {
                    config.extend(vm.pending_config.clone());
                }
                Ok(json!(config))
            }
            ["nodes", NODE, "qemu", id, "status", "current"] => {
                let vm = self.vms.get(&id.parse::<u16>()?).ok_or_else(|| anyhow!("VM {id} does not exist"))?;
                let mut status = json!({"status": if vm.running { "running" } else { "stopped" }, "vmid": id.parse::<u16>()?});
                if let Some(pid) = vm.pid {
                    status["pid"] = json!(pid);
                }
                if let Some(lock) = vm.config.get("lock") {
                    status["lock"] = json!(lock);
                }
                Ok(status)
            }
            ["nodes", NODE, "tasks", upid, "status"] => self.tasks.get(*upid).cloned().ok_or_else(|| anyhow!("no such task")),
            _ => bail!("simulated API does not implement GET {path}"),
        }
    }

    pub(super) fn api_set(&mut self, path: &str, arguments: &[(&str, String)]) -> Result<()> {
        let parts: Vec<&str> = path.trim_start_matches('/').split('/').collect();
        let ["nodes", NODE, "qemu", id, "config"] = parts.as_slice() else {
            bail!("simulated API does not implement PUT {path}")
        };
        let vm_id: u16 = id.parse()?;
        let mut config = self
            .vms
            .get(&vm_id)
            .ok_or_else(|| anyhow!("VM {vm_id} does not exist"))?
            .config
            .clone();
        ensure!(!config.contains_key("lock"), "VM is locked");
        for (key, value) in arguments {
            match *key {
                "scsi0" => {
                    let (storage, volume) = value
                        .split_once(':')
                        .ok_or_else(|| anyhow!("invalid volume"))?;
                    let name = format!("{}/{volume}", self.storage_pool(storage)?);
                    let size = self
                        .datasets
                        .get(&name)
                        .and_then(|value| value.get("volsize"))
                        .ok_or_else(|| anyhow!("volume {name} does not exist"))?;
                    let size: u64 = size.parse()?;
                    config.insert("scsi0".into(), format!("{value},size={}M", size / MIB));
                }
                "ide2" => {
                    let (storage, volume) = value
                        .split_once(':')
                        .ok_or_else(|| anyhow!("invalid volume"))?;
                    let pool = self.storage_pool(storage)?;
                    if volume == "cloudinit" {
                        let name = format!("{pool}/vm-{vm_id}-cloudinit");
                        self.zfs_create(&name, Some(4), &[])?;
                        config.insert(
                            "ide2".into(),
                            format!("{storage}:vm-{vm_id}-cloudinit,media=cdrom"),
                        );
                    } else {
                        let base = volume.split(',').next().unwrap_or_default();
                        ensure!(
                            self.datasets.contains_key(&format!("{pool}/{base}")),
                            "volume does not exist"
                        );
                        config.insert("ide2".into(), value.clone());
                    }
                }
                _ => {
                    config.insert(key.to_string(), value.clone());
                }
            }
        }
        config.insert(
            "digest".into(),
            format!("{:x}", Sha256::digest(serde_json::to_vec(&config)?)),
        );
        self.vms.get_mut(&vm_id).expect("existing VM").config = config;
        Ok(())
    }

    pub(super) fn api_create(&mut self, path: &str, arguments: &[(&str, String)]) -> Result<()> {
        ensure!(
            path == "/storage",
            "simulated API does not implement POST {path}"
        );
        let values: BTreeMap<String, String> = arguments
            .iter()
            .map(|(key, value)| (key.to_string(), value.clone()))
            .collect();
        let storage = values
            .get("storage")
            .cloned()
            .ok_or_else(|| anyhow!("storage id required"))?;
        ensure!(
            !self.storages.contains_key(&storage),
            "storage ID '{storage}' already defined"
        );
        let pool = values.get("pool").cloned().unwrap_or_default();
        ensure!(
            self.datasets.contains_key(&pool),
            "pool {pool} does not exist"
        );
        self.storages.insert(storage, values);
        Ok(())
    }

    fn task(&mut self, kind: &str, vm_id: u16) -> String {
        let serial = self.next();
        let upid =
            format!("UPID:{NODE}:{serial:08X}:{serial:08X}:{serial:08X}:{kind}:{vm_id}:root@pam:");
        let status = if self.stall_tasks {
            json!({"status": "running"})
        } else {
            json!({"status": "stopped", "exitstatus": "OK"})
        };
        self.tasks.insert(upid.clone(), status);
        upid
    }

    pub(super) fn api_task(
        &mut self,
        method: &str,
        path: &str,
        arguments: &[(&str, String)],
    ) -> Result<String> {
        let parts: Vec<&str> = path.trim_start_matches('/').split('/').collect();
        match (method, parts.as_slice()) {
            ("create", ["nodes", NODE, "qemu"]) => {
                let mut config: BTreeMap<String, String> = arguments
                    .iter()
                    .map(|(key, value)| (key.to_string(), value.clone()))
                    .collect();
                let vm_id: u16 = config
                    .remove("vmid")
                    .ok_or_else(|| anyhow!("vmid required"))?
                    .parse()?;
                ensure!(
                    !self.vms.contains_key(&vm_id),
                    "unable to create VM {vm_id} - VM {vm_id} already exists"
                );
                let serial = self.next();
                config.insert(
                    "smbios1".into(),
                    format!("uuid=00000000-0000-4000-8000-{serial:012x}"),
                );
                config.insert(
                    "vmgenid".into(),
                    format!("11111111-0000-4000-8000-{serial:012x}"),
                );
                config.insert("meta".into(), "creation-qemu=simulated".into());
                self.vms.insert(
                    vm_id,
                    SimulatedVm {
                        config,
                        pending_config: BTreeMap::new(),
                        running: false,
                        pid: None,
                    },
                );
                Ok(self.task("qmcreate", vm_id))
            }
            ("create", ["nodes", NODE, "qemu", id, "status", action]) => {
                let vm_id: u16 = id.parse()?;
                let pid = self.next();
                let vm = self
                    .vms
                    .get_mut(&vm_id)
                    .ok_or_else(|| anyhow!("VM {vm_id} does not exist"))?;
                ensure!(!vm.config.contains_key("lock"), "VM is locked");
                match *action {
                    "start" => {
                        ensure!(!vm.running, "VM {vm_id} already running");
                        vm.running = true;
                        vm.pid = Some(pid);
                        Ok(self.task("qmstart", vm_id))
                    }
                    "stop" | "shutdown" => {
                        vm.running = false;
                        vm.pid = None;
                        Ok(self.task("qmstop", vm_id))
                    }
                    _ => bail!("unsupported VM action"),
                }
            }
            ("delete", ["nodes", NODE, "qemu", id]) => {
                let vm_id: u16 = id.parse()?;
                let vm = self
                    .vms
                    .get(&vm_id)
                    .ok_or_else(|| anyhow!("VM {vm_id} does not exist"))?
                    .clone();
                ensure!(
                    vm.config.get("protection").map(String::as_str) != Some("1"),
                    "can't remove VM {vm_id} - protection mode enabled"
                );
                ensure!(!vm.running, "VM {vm_id} is running - destroy failed");
                ensure!(!vm.config.contains_key("lock"), "VM is locked");
                for (key, value) in &vm.config {
                    if !is_device(key) {
                        continue;
                    }
                    if let Some((storage, volume)) = value
                        .split(',')
                        .next()
                        .and_then(|volume| volume.split_once(':'))
                        && let Ok(pool) = self.storage_pool(storage)
                    {
                        self.datasets.remove(&format!("{pool}/{volume}"));
                    }
                }
                self.vms.remove(&vm_id);
                Ok(self.task("qmdestroy", vm_id))
            }
            _ => bail!("simulated API does not implement {method} {path}"),
        }
    }
}

fn parse_size(value: &str) -> Result<u64> {
    if let Some(number) = value.strip_suffix('M') {
        return Ok(number.parse::<u64>()? * MIB);
    }
    Ok(value.parse()?)
}

pub struct SimulatedWorld {
    path: PathBuf,
    lock: Mutex<()>,
}

impl SimulatedWorld {
    pub fn new(path: PathBuf) -> Self {
        Self {
            path,
            lock: Mutex::new(()),
        }
    }

    pub fn create(path: &Path, environment: &str) -> Result<Self> {
        let world = Self::new(path.to_path_buf());
        ensure!(!path.exists(), "simulated world already exists");
        world.save(&World::new(environment))?;
        Ok(world)
    }

    pub fn exists(&self) -> bool {
        self.path.exists()
    }

    pub fn load(&self) -> Result<World> {
        let bytes = fs::read(&self.path)
            .with_context(|| format!("reading simulated world {}", self.path.display()))?;
        serde_json::from_slice(&bytes).context("decoding simulated world")
    }

    fn save(&self, world: &World) -> Result<()> {
        let temporary = self.path.with_extension("tmp");
        {
            let mut file = fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(&temporary)?;
            file.write_all(&serde_json::to_vec_pretty(world)?)?;
            file.sync_all()?;
        }
        fs::rename(&temporary, &self.path)?;
        sync_parent(&self.path)
    }

    pub fn edit<T>(&self, action: impl FnOnce(&mut World) -> Result<T>) -> Result<T> {
        let _guard = self
            .lock
            .lock()
            .map_err(|_| anyhow!("simulated world lock poisoned"))?;
        let mut world = self.load()?;
        let result = action(&mut world)?;
        self.save(&world)?;
        Ok(result)
    }
}
