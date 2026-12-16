import AppKit
import HearthCore
import SwiftUI

struct FleetVmAction: Identifiable {
  /// One identity for the review sheet and its idempotent RPC.
  let id = UUID()
  let row: FleetVm
  let origin: MutationOrigin
  let kind: VmActionKind
  var restarting = false

  func startReview(for stopped: FleetVm) -> FleetVmAction {
    FleetVmAction(row: stopped, origin: origin, kind: .start)
  }
}

/// A disk or transfer sheet's VM and reviewed route. A sheet never rebinds its VM
/// to a later selection: a changed route yields no origin and the send is refused.
struct VmSheetTarget: Identifiable {
  let id = UUID()
  let vm: Vm
  let origin: MutationOrigin?
  var kind: FleetMaintenance = .grow
  func originForReview(current: MutationOrigin?) -> MutationOrigin? {
    origin == current ? origin : nil
  }
  var name: String { vm.name }
  var vmId: UInt16 { vm.vmId }
}

/// The single VM table: every trusted controller, with power actions reviewed in a
/// sheet and administrator disk/transfer actions bound to the VM's own server.
struct FleetVirtualMachinesView: View {
  @Environment(AppModel.self) private var model
  @Binding var showDeleted: Bool
  @Binding var serverFilter: UUID?
  let createVm: (UUID) -> Void
  @State private var search = ""
  @State private var selection: FleetVm.ID?
  @State private var action: FleetVmAction?
  @State private var maintenance: VmSheetTarget?
  @State private var sortOrder = [
    KeyPathComparator(\FleetVm.serverName), KeyPathComparator(\FleetVm.vmId),
  ]
  private var servers: [ServerProfile] {
    model.fleetServers.filter { serverFilter == nil || $0.id == serverFilter }
  }
  private var rows: [FleetVm] {
    model.fleetRows.filter {
      (serverFilter == nil || $0.serverId == serverFilter)
        && (showDeleted || $0.vm.state != .deleted)
        && (search.isEmpty || $0.name.localizedCaseInsensitiveContains(search)
          || $0.vm.owner.localizedCaseInsensitiveContains(search)
          || String($0.vmId).contains(search))
    }.sorted(using: sortOrder)
  }
  private var importedSections: [(server: ServerProfile, records: [ImportedVm])] {
    servers.compactMap { server in
      guard let records = model.dashboard(forServer: server.id)?.importedVms, !records.isEmpty
      else { return nil }
      return (server, records)
    }
  }

  var body: some View {
    VStack(alignment: .leading, spacing: 12) {
      if model.fleetServers.isEmpty {
        FirstConnectionView()
      } else {
        machineList
      }
    }
    .navigationTitle("Virtual Machines")
    .task(id: model.fleetServers.compactMap { model.origin(forServer: $0.id) }) {
      model.loadFleetIfNeeded()
    }
    .sheet(item: $action) { review in
      FleetVmActionSheet(action: review) { stopped in
        action = review.startReview(for: stopped)
      }
      .id(review.id)
    }
    .sheet(item: $maintenance) { target in maintenanceSheet(target) }
  }

  @ViewBuilder private var machineList: some View {
    HStack(spacing: 16) {
      ServerFilterPicker(selection: $serverFilter)
      Spacer(minLength: 0)
      Text("\(rows.count) VM\(rows.count == 1 ? "" : "s")").foregroundStyle(.secondary)
      HStack(spacing: 4) {
        Image(systemName: "magnifyingglass").foregroundStyle(.secondary)
        TextField("Name, owner or ID", text: $search)
          .textFieldStyle(.plain).accessibilityLabel("Search virtual machines")
        if !search.isEmpty {
          Button {
            search = ""
          } label: {
            Image(systemName: "xmark.circle.fill")
          }
          .buttonStyle(.plain).foregroundStyle(.secondary).help("Clear search")
        }
      }.padding(6).frame(maxWidth: 210)
        .background(.quaternary.opacity(0.5), in: RoundedRectangle(cornerRadius: 7))
    }.padding(.horizontal, 20)
    ServerStatusLines(servers: servers)
    if rows.isEmpty {
      emptyList
    } else {
      // Keep the native table's intrinsic size from expanding the split view.
      GeometryReader { geometry in
        table(compact: geometry.size.width < 860)
      }
    }
    if let row = rows.first(where: { $0.id == selection }) {
      VmSummary(row: row).id(row.id)
    }
    if !importedSections.isEmpty {
      ScrollView {
        VStack(alignment: .leading, spacing: 8) {
          ForEach(importedSections, id: \.server.id) { section in
            Text(section.server.name).font(.subheadline.weight(.semibold))
              .padding(.horizontal, 16)
            ImportedVirtualMachinesView(records: section.records, serverId: section.server.id)
          }
        }
      }
      .frame(maxHeight: 280)
    }
  }

  @ViewBuilder private var emptyList: some View {
    let loading = servers.contains { model.refreshing($0.id) }
    let complete = servers.allSatisfy {
      model.dashboard(forServer: $0.id) != nil && model.failure(forServer: $0.id) == nil
    }
    let eligible = servers.filter { model.createVmIssue(forServer: $0.id) == nil }
    if !search.isEmpty {
      ContentUnavailableView.search(text: search)
    } else if loading {
      ProgressView("Loading virtual machines…")
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    } else {
      ContentUnavailableView {
        Label(
          complete ? "No virtual machines" : "VM list unavailable", systemImage: "desktopcomputer")
      } description: {
        if !complete {
          Text("Refresh unavailable servers to load their VMs.")
        } else if eligible.isEmpty {
          Text(
            servers.first.flatMap { model.createVmIssue(forServer: $0.id) }
              ?? "VM creation is unavailable on these servers.")
        } else {
          Text("Create your first VM to get started.")
        }
      } actions: {
        if eligible.count == 1, let server = eligible.first {
          Button("New VM on \(server.name)…") { createVm(server.id) }
            .buttonStyle(.borderedProminent)
        } else if !complete {
          Button("Refresh Servers") { for server in servers { model.refresh(server.id) } }
        }
      }
      .frame(maxWidth: .infinity, maxHeight: .infinity)
    }
  }

  private func table(compact: Bool) -> some View {
    Table(rows, selection: $selection, sortOrder: $sortOrder) {
      TableColumn("Server", value: \.serverName) { row in
        VStack(alignment: .leading) {
          Text(row.serverName)
          if model.failure(forServer: row.serverId) != nil {
            Text("Stale").font(.caption).foregroundStyle(.orange)
          }
        }
      }.width(min: compact ? 65 : 75, ideal: compact ? 65 : 120, max: compact ? 65 : nil)
      TableColumn("Name", value: \.name) { row in
        VStack(alignment: .leading) {
          HStack(spacing: 5) {
            Text(row.vm.name).fontWeight(.medium).lineLimit(1)
            if model.dashboard(forServer: row.serverId)?.sshCommand(for: row.vm) != nil {
              Button {
                selection = row.id
              } label: {
                Image(systemName: "terminal")
              }
              .buttonStyle(.borderless)
              .accessibilityLabel("Show SSH details for \(row.name)")
              .help("Select to see the SSH command")
            }
          }
          if !row.runningDuplicates.isEmpty {
            Text(
              compact
                ? "Other copy active"
                : "Same name active on \(row.runningDuplicates.joined(separator: ", "))"
            ).font(
              .caption
            ).foregroundStyle(.orange)
          }
        }.help(
          row.qualifiedName
            + (row.runningDuplicates.isEmpty
              ? ""
              : " · Same name active on " + row.runningDuplicates.joined(separator: ", ")))
      }.width(min: compact ? 100 : 105, ideal: compact ? 100 : 190, max: compact ? 100 : nil)
      TableColumn("ID", value: \.vmId) { Text(String($0.vm.vmId)).monospacedDigit() }.width(
        compact ? 35 : 50)
      TableColumn(DisplayVocabulary.owner) { row in
        let own = model.dashboard(forServer: row.serverId)?.identity.userId == row.vm.owner
        Text(row.vm.owner).foregroundStyle(own ? .primary : .secondary)
      }.width(min: compact ? 80 : 65, ideal: compact ? 80 : 100, max: compact ? 80 : nil)
      TableColumn("Resources") { row in
        VStack(alignment: .leading, spacing: 1) {
          Text("\(Formatting.mib(row.vm.diskMib)) disk").font(.callout)
          Text(
            "\(Formatting.mib(row.vm.minMemoryMib))–\(Formatting.mib(row.vm.memoryMib)) RAM · \(row.vm.cores) vCPU"
          ).font(.caption).foregroundStyle(.secondary)
          if model.dashboard(forServer: row.serverId)?.diskShrinks.contains(where: {
            $0.vmId == row.vmId
          }) == true {
            Text("Recovery retained").font(.caption).foregroundStyle(.secondary)
          }
        }.monospacedDigit()
      }.width(min: compact ? 125 : 115, ideal: compact ? 125 : 165, max: compact ? 125 : nil)
      TableColumn("State") { row in
        if compact {
          Text(DisplayVocabulary.vmState(row.vm.state)).font(.caption)
        } else {
          VmStateBadge(state: row.vm.state)
        }
      }.width(compact ? 65 : 85)
      TableColumn("Actions") { row in actions(row, compact: compact) }.width(
        compact ? 90 : 105)
    }
  }

  @ViewBuilder private func actions(_ row: FleetVm, compact: Bool = false) -> some View {
    if let dashboard = model.dashboard(forServer: row.serverId),
      let origin = model.origin(forServer: row.serverId)
    {
      let power = model.availableActions(for: row)
      let disk = model.maintenanceActions(for: row)
      if dashboard.operations.contains(where: { $0.vmId == row.vmId && $0.status == .blocked }) {
        Text(DisplayVocabulary.needsInvestigation)
          .help("Review Activity on this VM’s server").font(.caption)
          .foregroundStyle(.orange)
      } else if dashboard.diskShrinks.contains(where: {
        $0.owner == row.vm.owner && $0.vmId != row.vmId
      }) {
        Text("Owner disk shrink pending").font(.caption).foregroundStyle(.secondary)
          .help("Finish this owner's disk shrink on another VM first.")
      } else if dashboard.operations.contains(where: {
        $0.vmId == row.vmId && !$0.status.isTerminal
      }) {
        Text("In progress").help("Review Activity on this VM’s server").font(.caption)
          .foregroundStyle(.secondary)
      } else if model.isVmBusy(row.vmId, on: row.serverId) {
        Text("Pending").help("Open Activity → Pending Requests for this VM’s server").font(.caption)
          .foregroundStyle(.secondary)
      } else if power.isEmpty && disk.isEmpty {
        Text("—").foregroundStyle(.secondary).help(menuHelp(row, empty: true))
      } else {
        Menu("Actions") {
          ForEach(power, id: \.self) { kind in
            let issue = model.actionIssue(for: row, kind: kind, origin: origin)
            Button {
              action = FleetVmAction(row: row, origin: origin, kind: kind)
            } label: {
              Text(actionTitle(kind) + "…")
              if let issue { Text(issue) }
            }
            .disabled(issue != nil)
            .help(issue ?? "")
            if kind == .shutdown && model.canReviewRestart(row) {
              Button("Restart…") {
                action = FleetVmAction(row: row, origin: origin, kind: .shutdown, restarting: true)
              }
              .disabled(issue != nil)
              .help(issue ?? "Shut down gracefully, then review Start separately")
            }
          }
          if !disk.isEmpty {
            if !power.isEmpty { Divider() }
            ForEach(disk, id: \.self) { kind in
              Button {
                openMaintenance(kind, row: row)
              } label: {
                Label(maintenanceTitle(kind), systemImage: maintenanceIcon(kind))
              }
              .help(
                "Opens on \(row.serverName).")
            }
          }
        }.fixedSize()
          .controlSize(compact ? .small : .regular)
          .disabled(model.failure(forServer: row.serverId) != nil)
          .accessibilityLabel("Actions for \(row.vm.name) on \(row.serverName)")
          .help(menuHelp(row, empty: false))
      }
    }
  }

  private func menuHelp(_ row: FleetVm, empty: Bool) -> String {
    if model.failure(forServer: row.serverId) != nil {
      return "Refresh \(row.serverName) successfully before changing this VM."
    }
    if empty {
      return model.dashboard(forServer: row.serverId).map {
        Permissions(identity: $0.identity).canManage(row.vm)
      } == true
        ? "No actions are available in this VM's current state."
        : "Only the VM's owner or an administrator can change it."
    }
    if !row.runningDuplicates.isEmpty {
      return "Starting this copy is unavailable while a same-named VM is active elsewhere."
    }
    return "Power actions are reviewed before sending. Disabled items explain why."
  }

  private func maintenanceTitle(_ kind: FleetMaintenance) -> String {
    switch kind {
    case .grow: "Expand Disk…"
    case .shrink: "Shrink Disk…"
    case .finishShrink: "Finish Shrink…"
    case .move: "Move VM…"
    }
  }
  private func maintenanceIcon(_ kind: FleetMaintenance) -> String {
    switch kind {
    case .grow: "arrow.up.left.and.arrow.down.right"
    case .shrink: "arrow.down.right.and.arrow.up.left"
    case .finishShrink: "checkmark.shield"
    case .move: "arrow.left.arrow.right"
    }
  }

  /// Disk and transfer sheets review against the selected server, so opening one
  /// selects the VM's server first; its origin is captured after that selection.
  private func openMaintenance(_ kind: FleetMaintenance, row: FleetVm) {
    model.selectServer(row.serverId)
    guard let origin = model.origin(forServer: row.serverId), origin == model.requestOrigin
    else { return }
    maintenance = VmSheetTarget(vm: row.vm, origin: origin, kind: kind)
  }

  @ViewBuilder private func maintenanceSheet(_ target: VmSheetTarget) -> some View {
    let origin = target.originForReview(current: model.requestOrigin)
    switch target.kind {
    case .grow: DiskGrowthSheet(vm: target.vm, origin: origin)
    case .shrink, .finishShrink:
      DiskShrinkSheet(
        vm: target.vm, origin: origin,
        recovery: target.origin.flatMap { model.dashboard(forServer: $0.serverId) }?.diskShrinks
          .first { $0.vmId == target.vmId })
    case .move: MigrationSheet(target: MigrationSheetTarget(vm: target.vm, origin: origin))
    }
  }
}

private struct FleetVmActionSheet: View {
  @Environment(AppModel.self) private var model
  @Environment(\.dismiss) private var dismiss
  let action: FleetVmAction
  let reviewStart: (FleetVm) -> Void
  @State private var shutdownId: String?
  @State private var confirmation = ""
  @State private var failure: String?
  @State private var sending = false
  @State private var attempted = false
  /// Release the adopted VM's storage allocation after the delete; on by default.
  @State private var releaseStorage = true
  private var title: String {
    actionTitle(action.kind)
  }
  /// The allocation this delete can also release, if any.
  private var releasable: StorageAllocation? {
    guard action.kind == .delete else { return nil }
    return model.dashboard(forServer: action.row.serverId)?
      .storageReleasableWithDelete(forVm: action.row.vmId)
  }
  private var request: VmActionRequest {
    .confirmed(
      requestId: action.id, vmId: action.row.vmId, kind: action.kind,
      releaseStorage: releaseStorage, offer: releasable)
  }
  private var issue: String? {
    if let issue = model.actionIssue(for: action.row, kind: action.kind, origin: action.origin) {
      return issue
    }
    guard request.retireStorage else { return nil }
    return model.dashboard(forServer: action.row.serverId)?.requestIssue(
      .vmAction(request), catalog: nil)
  }
  /// The allocation's reservation as last read from host inventory, else its budget.
  private func reservation(_ allocation: StorageAllocation) -> String {
    let reserved = model.inventory(forServer: action.row.serverId)?.datasets
      .first { $0["name"] == allocation.dataset }?["reservation"].flatMap { UInt64($0) }
    return reserved.map { Formatting.bytes($0) } ?? Formatting.mib(allocation.budgetMib)
  }
  private var required: String? { action.row.confirmationRequired(for: action.kind) }
  var body: some View {
    if let shutdownId {
      RestartProgress(action: action, shutdownId: shutdownId, reviewStart: reviewStart)
    } else {
      review
    }
  }
  private var review: some View {
    VStack(alignment: .leading, spacing: 14) {
      if action.restarting {
        Label("Restart · Step 1 of 2", systemImage: "arrow.clockwise").foregroundStyle(.secondary)
      }
      Text("\(title) \(action.row.vm.name)?").font(.title2.weight(.semibold))
      LabeledContent("Server", value: action.row.serverName)
      LabeledContent("VM", value: "\(action.row.vm.vmId)")
      LabeledContent(DisplayVocabulary.owner, value: action.row.vm.owner)
      if action.row.existing && [.stop, .delete].contains(action.kind) {
        Text(
          "This is an existing VM with its own data and configuration. Recreating an image does not recover its current disks."
        ).foregroundStyle(.orange)
      }
      switch action.kind {
      case .delete:
        Text("The VM and its disks will be permanently deleted.")
        if let releasable {
          Toggle(isOn: $releaseStorage) {
            Text(
              "Also release its \(reservation(releasable)) storage allocation (\(releasable.dataset))"
            )
            Text(
              "Frees the reservation in the pool once the delete is verified. The VM's data is already removed by the delete."
            )
          }
          .toggleStyle(.checkbox).disabled(sending || attempted)
        }
      case .stop: Text("Force the guest off. Running work inside it will be interrupted.")
      case .shutdown:
        Text("Request a clean shutdown. Hearth will never force the guest off.")
        if action.restarting {
          Text(
            "After the controller verifies shutdown, review Start separately. Closing this window leaves the VM stopped once shutdown completes."
          )
          .foregroundStyle(.secondary)
        }
      default:
        Text(
          "Start this VM on \(action.row.serverName). Ensure another copy is not providing the same services."
        )
      }
      if let required {
        Text("Type \(required) to confirm.")
        TextField(required, text: $confirmation).textFieldStyle(.roundedBorder)
          .autocorrectionDisabled()
      }
      if let issue, !sending && !attempted { Text(issue).foregroundStyle(.orange) }
      if let failure { Text(failure).foregroundStyle(.red).textSelection(.enabled) }
      if sending {
        HStack {
          ProgressView().controlSize(.small)
          Text(
            "\(model.sendState(vmId: action.row.vmId, on: action.row.serverId)?.rawValue ?? "Queued") to \(action.row.serverName)…"
          )
        }.font(.callout)
      }
      HStack {
        Spacer()
        if sending, let entry = model.inFlightEntry(vmId: action.row.vmId, on: action.row.serverId),
          model.mutationSendStates[entry.id] == .queued
        {
          Button("Cancel Queued Request", role: .cancel) { model.cancelMutation(entry.id) }
            .keyboardShortcut(.cancelAction)
        } else {
          Button(attempted ? "Close" : "Cancel", role: .cancel) { dismiss() }.keyboardShortcut(
            .cancelAction
          ).disabled(sending)
        }
        if !attempted {
          Button(title) { send() }.disabled(
            sending || issue != nil || (required != nil && confirmation != required))
        }
      }
    }.padding(20).frame(width: 490)
      .interactiveDismissDisabled(sending)
      .onExitCommand {
        if sending {
          if let entry = model.inFlightEntry(vmId: action.row.vmId, on: action.row.serverId),
            model.mutationSendStates[entry.id] == .queued
          {
            model.cancelMutation(entry.id)
          }
        } else {
          dismiss()
        }
      }
  }
  private func send() {
    guard issue == nil else { return }
    sending = true
    attempted = true
    Task {
      defer { sending = false }
      do throws(RpcFailure) {
        let result = try await model.performMutation(.vmAction(request), origin: action.origin)
        if action.restarting, case .operation(let shutdown) = result {
          shutdownId = shutdown.operationId
        } else {
          dismiss()
        }
      } catch {
        // Rejections are final and configuration errors explain themselves;
        // only an unknown or unsent outcome can be retried with the same ID.
        var retryable = !error.isDefinitiveRejection
        if case .configuration = error { retryable = false }
        failure =
          retryable
          ? "\(error.detail) Retry with the same request ID in Activity → Pending Requests on \(action.row.serverName)."
          : "\(error.title): \(error.detail)"
      }
    }
  }
}

private func actionTitle(_ kind: VmActionKind) -> String {
  switch kind {
  case .start: "Start"
  case .shutdown: "Shut Down"
  case .stop: "Force Stop"
  case .delete: "Delete"
  }
}

private struct RestartProgress: View {
  @Environment(AppModel.self) private var model
  @Environment(\.dismiss) private var dismiss
  let action: FleetVmAction
  let shutdownId: String
  let reviewStart: (FleetVm) -> Void

  var body: some View {
    let row = action.row
    let unchanged = model.origin(forServer: row.serverId) == action.origin
    let dashboard = unchanged ? model.dashboard(forServer: row.serverId) : nil
    let operation = dashboard?.operations.first { $0.operationId == shutdownId }
    let stopped = dashboard.flatMap { row.stoppedAfterShutdown(shutdownId, dashboard: $0) }
    let issue = stopped.flatMap { model.actionIssue(for: $0, kind: .start, origin: action.origin) }
    VStack(alignment: .leading, spacing: 16) {
      Label("Restart · Step 2 of 2", systemImage: "arrow.clockwise").foregroundStyle(.secondary)
      Text(row.qualifiedName).font(.title2.weight(.semibold))
      if !unchanged {
        Text("The profile changed. Close this review and verify the original server in Activity.")
      } else if let failure = model.failure(forServer: row.serverId) {
        FailureBox(title: failure.title, detail: failure.detail)
      } else if stopped != nil {
        Label("Shutdown verified. Review Start when you’re ready.", systemImage: "checkmark.circle")
        DisabledReason(text: issue)
      } else if operation?.status.isActive == true || model.refreshing(row.serverId) {
        HStack {
          ProgressView().controlSize(.small)
          Text("Waiting for the controller to verify a clean shutdown…")
        }
      } else {
        Text(
          "Couldn’t verify a completed shutdown and stopped VM. Refresh or check the operation in Activity."
        )
        .foregroundStyle(.orange)
      }
      Text(
        "Closing this review never starts the VM. You can choose Start later in Virtual Machines."
      )
      .font(.callout).foregroundStyle(.secondary)
      HStack {
        if unchanged {
          Button("Refresh Servers") { model.refreshAll() }.disabled(model.fleetIsRefreshing)
        }
        Spacer()
        Button("Close", role: .cancel) { dismiss() }.keyboardShortcut(.cancelAction)
        Button("Review Start…") {
          if let stopped, issue == nil { reviewStart(stopped) }
        }.disabled(stopped == nil || issue != nil)
      }
    }.padding(20).frame(width: 490)
  }
}

private struct VmSummary: View {
  @Environment(AppModel.self) private var model
  let row: FleetVm
  @State private var copied = false

  var body: some View {
    let dashboard = model.dashboard(forServer: row.serverId)
    VStack(alignment: .leading, spacing: 8) {
      HStack {
        Text(row.qualifiedName).font(.headline)
        Text("VM \(String(row.vmId)) · \(row.vm.owner)").foregroundStyle(.secondary)
        Spacer()
        VmStateBadge(state: row.vm.state)
      }
      if let command = dashboard?.sshCommand(for: row.vm) {
        HStack {
          Label(command, systemImage: "terminal")
            .font(.body.monospaced()).textSelection(.enabled)
          Spacer()
          Button {
            NSPasteboard.general.clearContents()
            copied = NSPasteboard.general.setString(command, forType: .string)
          } label: {
            Label(
              copied ? "Copied" : "Copy SSH Command",
              systemImage: copied ? "checkmark" : "doc.on.doc")
          }
          .disabled(model.failure(forServer: row.serverId) != nil)
          .accessibilityIdentifier("copy-ssh-command")
          .onChange(of: command) { copied = false }
          .task(id: copied) {
            guard copied else { return }
            try? await Task.sleep(for: .seconds(2))
            copied = false
          }
        }
        Text(
          (row.vm.state == .stopped ? "Start this VM first. " : "")
            + "Use the matching SSH key and a network route to this address. You may need a VPN or jump host. Hearth hasn’t tested the connection."
        )
        .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
      } else {
        Text(
          "\(Formatting.mib(row.vm.diskMib)) disk · \(Formatting.mib(row.vm.minMemoryMib))–\(Formatting.mib(row.vm.memoryMib)) memory · \(row.vm.cores) vCPU"
        )
        .font(.callout).foregroundStyle(.secondary)
      }
    }
    .frame(maxWidth: .infinity, alignment: .leading)
    .padding(.horizontal, 20).padding(.bottom, 14)
  }
}
