import HearthCore
import SwiftUI

/// The per-server home: who you are there, what kind of controller it is, your own
/// budget, operation health and data freshness. Hardware inventory is admin-only
/// and is never requested for members.
struct ServersView: View {
  @Environment(AppModel.self) private var model
  @State private var retiring: RetireStorageTarget?

  let showMachines: (UUID) -> Void
  let showActivity: (ActivityTab, UUID?) -> Void
  let createVm: (UUID) -> Void

  var body: some View {
    Group {
      if model.fleetServers.isEmpty {
        FirstConnectionView()
      } else {
        ScrollView {
          LazyVStack(alignment: .leading, spacing: 16) {
            ForEach(model.fleetServers) { server in
              serverCard(server)
            }
          }
          .padding(20)
        }
      }
    }
    .navigationTitle("Overview")
    .task(id: model.fleetServers.compactMap { model.origin(forServer: $0.id) }) {
      model.refreshServers(onlyStale: true)
    }
    .sheet(item: $retiring) { target in RetireStorageSheet(target: target) }
  }

  private func serverCard(_ server: ServerProfile) -> some View {
    let dashboard = model.dashboard(forServer: server.id)
    let physical = dashboard?.backend == .physicalTrial
    return GroupBox {
      VStack(alignment: .leading, spacing: 16) {
        HStack(spacing: 10) {
          Image(systemName: "server.rack")
            .font(.title2).foregroundStyle(.tint)
          Text(server.name).font(.title2.weight(.semibold)).lineLimit(1)
          if let dashboard { BackendBadge(backend: dashboard.backend) }
          Spacer()
          if model.refreshing(server.id) {
            ProgressView().controlSize(.small)
          }
          Text(model.freshness(server.id)).font(.caption).foregroundStyle(.secondary)
          Button {
            model.refreshServer(server.id, forceDashboard: true)
          } label: {
            Image(systemName: "arrow.clockwise")
          }.disabled(model.refreshing(server.id))
            .accessibilityLabel("Refresh \(server.name)")
            .help("Refresh \(server.name)")
        }
        if let dashboard {
          HStack(spacing: 8) {
            Label(dashboard.identity.userId, systemImage: "person.crop.circle").textSelection(
              .enabled)
            RoleBadge(role: dashboard.identity.role)
            Text("Environment \(SafeText.sanitize(dashboard.environment, limit: 64))")
              .lineLimit(1).truncationMode(.middle).textSelection(.enabled)
            Spacer(minLength: 0)
            if model.autoRefreshPaused(server.id) {
              AutoRefreshPausedBanner(serverId: server.id)
            } else if model.pollingEnabled(forServer: server.id) {
              Label("Auto-refresh on", systemImage: "clock.arrow.circlepath")
            }
          }.font(.callout).foregroundStyle(.secondary)
          if physical {
            Label(
              "Actions run on real hardware within this controller’s disposable resource limits.",
              systemImage: "exclamationmark.triangle.fill"
            )
            .font(.callout).foregroundStyle(.orange)
            .fixedSize(horizontal: false, vertical: true)
          }
          Divider()
          HStack(alignment: .top, spacing: 24) {
            budgetSummary(dashboard)
            Divider()
            activitySummary(dashboard, server: server)
          }
        } else if !server.isTrusted {
          Label(
            "Review this profile and trust its public identity before connecting.",
            systemImage: "lock")
          SettingsLink { Text("Open Settings…") }
        } else if !model.refreshing(server.id) && model.failure(forServer: server.id) == nil {
          Text("Refresh to read this server’s dashboard.").foregroundStyle(.secondary)
        }
        if let failure = model.failure(forServer: server.id), server.isTrusted {
          FailureBox(title: failure.title, detail: failure.detail)
          if case .configuration = failure { SettingsLink { Text("Open Settings…") } }
        }
        if let dashboard, Permissions(identity: dashboard.identity).isAdmin,
          dashboard.backend != .managed || dashboard.supports("host_inventory")
        {
          Divider()
          DisclosureGroup {
            hardware(server)
              .padding(.top, 10)
          } label: {
            Label("Hardware and storage", systemImage: "cpu").font(.headline)
          }
        }
      }.padding(12)
    }
    .overlay {
      if physical {
        RoundedRectangle(cornerRadius: 8).strokeBorder(.orange.opacity(0.7), lineWidth: 1.5)
          .allowsHitTesting(false)
      }
    }
  }

  private func budgetSummary(_ dashboard: DashboardResult) -> some View {
    let budget = dashboard.budget
    let identity = dashboard.identity
    let vmCount = OwnedUsage(vms: dashboard.namespaceVms, owner: identity.userId).activeVmCount
    return VStack(alignment: .leading, spacing: 9) {
      Text("Your budget").font(.headline)
      meter("Disk", used: budget.allocatedMib, limit: budget.budgetMib)
      meter("Memory", used: budget.memoryAllocatedMib, limit: identity.maxMemoryBudgetMib)
      meter(
        "Minimum memory", used: budget.minMemoryAllocatedMib, limit: identity.minMemoryBudgetMib)
      HStack(spacing: 18) {
        Label("\(budget.coresAllocated) of \(identity.maxCores) cores", systemImage: "cpu")
        Label("\(vmCount) of \(identity.maxVms) VMs", systemImage: "desktopcomputer")
      }
      Text("\(Formatting.mib(budget.remainingMib)) disk remaining")
        .foregroundStyle(.secondary)
      if dashboard.storageAllocations.contains(where: {
        $0.owner == identity.userId && !$0.acceptsNewVms
      }) {
        Text("Existing VMs with fixed allocations have separate budgets.")
          .font(.caption).foregroundStyle(.secondary)
      }
    }
    .frame(maxWidth: .infinity, alignment: .leading)
    .font(.callout).monospacedDigit()
  }

  private func meter(_ title: String, used: UInt64, limit: UInt64) -> some View {
    let fraction = Formatting.fraction(used, of: limit)
    return VStack(spacing: 4) {
      LabeledContent(title, value: "\(Formatting.mib(used)) of \(Formatting.mib(limit))")
      ProgressView(value: fraction)
        .tint(fraction >= 0.9 ? .orange : .accentColor)
        .accessibilityHidden(true)
    }
  }

  private func activitySummary(_ dashboard: DashboardResult, server: ServerProfile) -> some View {
    let visible = dashboard.vms.filter { $0.state != .deleted }
    let running = visible.filter { $0.state == .running }.count
    let active = dashboard.operations.filter { $0.status.isActive }.count
    let investigate = dashboard.operations.filter { $0.status == .blocked }.count
    let pending = PendingFilter.entries(model.ledger.entries, serverFilter: server.id).count
    return VStack(alignment: .leading, spacing: 10) {
      Text("Virtual Machines").font(.headline)
      Text("\(running) running · \(visible.count) total").foregroundStyle(.secondary)
      HStack {
        Button("View VMs") { showMachines(server.id) }
        if model.createVmIssue(forServer: server.id) == nil {
          Button("New VM…", systemImage: "plus") { createVm(server.id) }
        }
      }
      Divider()
      Text("Activity").font(.headline)
      Button {
        showActivity(.operations, server.id)
      } label: {
        Label("\(active) active operations", systemImage: "waveform.path.ecg")
      }.buttonStyle(.link)
      if investigate > 0 {
        Button {
          showActivity(.operations, server.id)
        } label: {
          Label("\(investigate) need investigation", systemImage: "exclamationmark.octagon")
        }.buttonStyle(.link).tint(.orange)
      }
      if pending > 0 {
        Button {
          showActivity(.pending, server.id)
        } label: {
          Label("Pending requests (\(pending))", systemImage: "tray")
        }.buttonStyle(.link)
      }
    }
    .frame(minWidth: 196, maxWidth: 280, alignment: .leading)
    .font(.callout).monospacedDigit()
  }

  @ViewBuilder
  private func hardware(_ server: ServerProfile) -> some View {
    VStack(alignment: .leading, spacing: 14) {
      VStack(alignment: .leading, spacing: 14) {
        if let inventory = model.inventory(forServer: server.id) {
          specifications(inventory)
          DisclosureGroup("Physical disks and ZFS pool") {
            VStack(alignment: .leading, spacing: 8) {
              ForEach(inventory.blockDevices.filter { $0.type == "disk" }) { disk in
                DiskLayoutRow(device: disk)
              }
              Text(inventory.zpoolTopology).font(.caption.monospaced()).textSelection(
                .enabled)
            }.frame(maxWidth: .infinity, alignment: .leading).padding(.top, 8)
          }
          DisclosureGroup("User allocations and VM usage") {
            VStack(alignment: .leading, spacing: 12) {
              ForEach(inventory.storageAllocations) { allocation in
                allocationView(allocation, inventory: inventory, server: server)
              }
            }.padding(.top, 8)
          }
          DisclosureGroup("All ZFS datasets and volumes") {
            VStack(alignment: .leading, spacing: 5) {
              ForEach(inventory.datasets, id: \.self) { dataset in
                HStack(alignment: .firstTextBaseline) {
                  Text(dataset["name"] ?? "").font(.caption.monospaced())
                    .padding(
                      .leading,
                      CGFloat((dataset["name"] ?? "").filter { $0 == "/" }.count) * 10)
                  Spacer(minLength: 12)
                  Text(
                    "Charged \(bytes(dataset["used"])) · Available \(bytes(dataset["available"]))"
                  )
                  .font(.caption).foregroundStyle(.secondary)
                }
              }
            }.padding(.top, 8)
          }
          Text("Captured \(Formatting.captureDate(inventory.capturedAt))").font(.caption)
            .foregroundStyle(.secondary)
        } else if model.sessions[server.id]?.isInventoryRefreshing == true {
          HStack {
            ProgressView().controlSize(.small)
            Text("Loading hardware and storage…")
          }
        } else if model.inventoryFailure(forServer: server.id) == nil {
          Text("Hardware and storage has not loaded. Refresh this server.").foregroundStyle(
            .secondary)
        }
        if let failure = model.inventoryFailure(forServer: server.id) {
          FailureBox(title: failure.title, detail: failure.detail)
        }
      }
    }
  }

  private func specifications(_ inventory: HostInventory) -> some View {
    VStack(alignment: .leading, spacing: 6) {
      Text(inventory.cpuModel).font(.headline)
      Text(
        "\(inventory.cpuSockets) sockets · \(inventory.logicalCpus) logical CPUs · \(bytes(String(inventory.memoryTotalBytes))) RAM"
      )
      Text("RAM in use: \(bytes(String(inventory.memoryUsedBytes))) · \(inventory.pveVersion)")
        .font(.callout).foregroundStyle(.secondary)
      Text(
        "ZFS pool: \(bytes(String(inventory.poolSizeBytes))) usable · \(bytes(String(inventory.poolAllocatedBytes))) allocated · \(bytes(String(inventory.poolFreeBytes))) physical free"
      )
      .font(.callout)
      Text(
        "Unreserved space: \(bytes(inventory.datasets.first(where: { $0["name"] == "rpool" })?["available"]))"
      )
      .font(.callout).foregroundStyle(.secondary)
    }
  }

  private func allocationView(
    _ allocation: StorageAllocation, inventory: HostInventory, server: ServerProfile
  ) -> some View {
    let dashboard = model.dashboard(forServer: server.id)
    let vms =
      dashboard?.vms.filter { allocation.vmIds.contains($0.vmId) && $0.state != .deleted } ?? []
    let datasets = inventory.datasets.filter {
      $0["name"] == allocation.dataset || ($0["name"] ?? "").hasPrefix(allocation.dataset + "/")
    }
    let root = datasets.first { $0["name"] == allocation.dataset }
    let written = datasets.reduce(UInt64(0)) { $0 + (UInt64($1["usedbydataset"] ?? "") ?? 0) }
    let snapshots = datasets.reduce(UInt64(0)) { $0 + (UInt64($1["usedbysnapshots"] ?? "") ?? 0) }
    return VStack(alignment: .leading, spacing: 6) {
      HStack {
        Label(allocation.owner, systemImage: "person")
        Spacer()
        Text("\(Formatting.mib(allocation.budgetMib)) budget").fontWeight(.medium)
      }
      Text(allocation.dataset).font(.caption.monospaced()).textSelection(.enabled)
      Text(
        "Reserved \(bytes(root?["reservation"])) · ZFS charged \(bytes(root?["used"])) · Available \(bytes(root?["available"]))"
      )
      .font(.caption).foregroundStyle(.secondary)
      Text("Written data \(bytes(String(written))) · Snapshots \(bytes(String(snapshots)))")
        .font(.caption).foregroundStyle(.secondary)
      ForEach(vms) { vm in
        HStack {
          Text("\(vm.name) · VM \(String(vm.vmId))")
          Spacer()
          Text(
            "\(Formatting.mib(vm.diskMib)) disk · \(Formatting.mib(vm.memoryMib)) RAM · \(vm.cores) vCPU"
          )
          VmStateBadge(state: vm.state)
        }.font(.callout)
      }
      if vms.isEmpty {
        Text("No active VMs in this allocation").font(.caption).foregroundStyle(.secondary)
      }
      if let deleted = retirableVm(allocation, dashboard: dashboard),
        let origin = model.origin(forServer: server.id)
      {
        HStack {
          Text(
            "\(deleted.name) · VM \(deleted.vmId) was deleted; this allocation still holds its reservation."
          )
          .font(.caption).foregroundStyle(.secondary)
          Spacer()
          Button("Retire Storage…", role: .destructive) {
            retiring = RetireStorageTarget(
              serverName: server.name, origin: origin, vm: deleted, allocation: allocation,
              reservedBytes: root?["reservation"].flatMap { UInt64($0) })
          }
          .disabled(model.isVmBusy(deleted.vmId, on: server.id))
        }
      }
      Text(
        "ZFS figures include filesystem and storage overhead. Written data is measured at the host, not free space inside the guest."
      )
      .font(.caption).foregroundStyle(.secondary)
    }.padding(12).background(.quaternary.opacity(0.4), in: RoundedRectangle(cornerRadius: 8))
  }

  /// The deleted adopted VM whose leftover allocation this is, if it can be retired.
  private func retirableVm(_ allocation: StorageAllocation, dashboard: DashboardResult?) -> Vm? {
    guard let dashboard, allocation.vmIds.count == 1, let id = allocation.vmIds.first,
      dashboard.retirableAllocation(forVm: id)?.id == allocation.id,
      !dashboard.operations.contains(where: { $0.vmId == id && !$0.status.isTerminal })
    else { return nil }
    return dashboard.vms.first { $0.vmId == id }
  }

  private func bytes(_ value: String?) -> String {
    guard let value, let count = UInt64(value) else { return "—" }
    return Formatting.bytes(count)
  }
}

private struct DiskLayoutRow: View {
  let device: BlockDevice
  var body: some View {
    VStack(alignment: .leading, spacing: 5) {
      HStack {
        Label(
          device.path, systemImage: device.type == "disk" ? "internaldrive" : "rectangle.split.3x1")
        if device.type == "disk" { Text(device.rota == true ? "HDD" : "SSD") }
        Text(Formatting.bytes(device.size))
        Text(
          [device.model, device.serial, device.fstype].compactMap { $0 }.joined(separator: " · ")
        )
        .foregroundStyle(.secondary)
      }.font(.caption)
      ForEach(device.children ?? []) { child in
        AnyView(DiskLayoutRow(device: child)).padding(.leading, 18)
      }
    }
  }
}
