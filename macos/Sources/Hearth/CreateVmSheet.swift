import HearthCore
import SwiftUI

struct CreateVmSheet: View {
  let origin: MutationOrigin?
  @Environment(AppModel.self) private var model
  @Environment(\.dismiss) private var dismiss
  @State private var draft = CreateVmDraft()
  @State private var issues: [String] = []
  @State private var catalog: ImageCatalog?
  @State private var loadingCatalog = false
  @State private var catalogFailure: String?

  private var dashboard: DashboardResult? {
    guard let origin, model.origin(forServer: origin.serverId) == origin else { return nil }
    return model.dashboard(forServer: origin.serverId)
  }
  private var permissions: Permissions { Permissions(identity: dashboard?.identity) }
  private var managed: Bool { dashboard?.backend == .managed }
  private var targetOwner: String { draft.owner.isEmpty ? permissions.userId ?? "" : draft.owner }
  private var selectedImage: ApprovedImage? {
    catalog?.images.first { $0.imageSha256 == draft.imageSha256 }
  }
  private var restriction: String? {
    guard let origin, let dashboard else {
      return "The server profile changed. Close this form and choose a server again."
    }
    if let issue = model.createVmIssue(forServer: origin.serverId) { return issue }
    if dashboard.diskShrinks.contains(where: { $0.owner == targetOwner }) {
      return "Finish this owner’s disk shrink before creating another VM."
    }
    if draft.owner.isEmpty {
      if !dashboard.identity.ready {
        return "Your storage is still being prepared. Refresh to check its status."
      }
    } else if !permissions.canChooseVmOwner
      || !dashboard.users.contains(where: {
        $0.userId == targetOwner && $0.ready && $0.state == .active
      })
    {
      return "Choose an active owner whose storage is ready."
    }
    return nil
  }

  var body: some View {
    VStack(alignment: .leading, spacing: 14) {
      HStack {
        Text("New Virtual Machine").font(.title2.weight(.semibold))
        Spacer()
        Label(model.serverName(on: origin), systemImage: "server.rack").foregroundStyle(.secondary)
      }
      Form {
        Section {
          TextField("Name", text: $draft.name, prompt: Text("dev-workspace"))
            .autocorrectionDisabled()
          if permissions.canChooseVmOwner {
            Picker("Owner", selection: $draft.owner) {
              Text("Myself (\(permissions.userId ?? ""))").tag("")
              ForEach((dashboard?.users ?? []).filter { $0.state == .active && $0.ready }) { user in
                if user.userId != permissions.userId {
                  Text(user.userId).tag(user.userId)
                }
              }
            }
          }
          if managed {
            imagePicker
          } else if dashboard != nil {
            Text("This controller creates a blank root disk in lab storage.")
              .font(.callout).foregroundStyle(.secondary)
          }
        }
        if managed, let origin, let identity = model.registry.server(origin.serverId)?.identity {
          GuestKeyField(
            store: GuestKeyStore(identity: identity, owner: targetOwner),
            owner: targetOwner, value: $draft.sshPublicKey
          )
          .id(targetOwner)
        }
        Section("Resources") {
          TextField("Disk (MiB)", text: $draft.diskMib)
          TextField("Memory (MiB)", text: $draft.memoryMib)
          TextField("Minimum memory (MiB)", text: $draft.minMemoryMib)
          TextField("Cores", text: $draft.cores)
          if let dashboard, draft.owner.isEmpty {
            let budget = dashboard.budget
            Text("\(Formatting.mib(budget.remainingMib)) of \(Formatting.mib(budget.budgetMib)) disk remaining")
              .font(.caption).foregroundStyle(.secondary)
            if let charge = draft.estimatedDiskChargeMib {
              let exceeds = charge > budget.remainingMib
              Label("Estimated disk charge including overhead · \(charge) MiB",
                    systemImage: exceeds ? "exclamationmark.triangle" : "internaldrive")
                .font(.caption).foregroundStyle(exceeds ? .orange : .secondary)
            }
          } else if let allocation = dashboard?.storageAllocations.first(where: {
            $0.owner == targetOwner && $0.acceptsNewVms
          }) {
            Text("\(allocation.dataset) · \(Formatting.mib(allocation.budgetMib)) budget")
              .font(.caption).foregroundStyle(.secondary).textSelection(.enabled)
          }
        }
      }
      .formStyle(.grouped)
      .onChange(of: targetOwner) {
        draft.sshPublicKey = ""
        issues = []
      }
      DisabledReason(text: restriction)
      IssueList(messages: issues)
      HStack {
        Spacer()
        Button("Cancel", role: .cancel) { dismiss() }.keyboardShortcut(.cancelAction)
        Button("Create VM") { create() }
          .keyboardShortcut(.defaultAction)
          .disabled(restriction != nil || (managed && (loadingCatalog || selectedImage == nil)))
      }
    }
    .padding(20)
    .frame(width: 570, height: 610)
    .task {
      if managed {
        draft.diskMib = "4096"
        draft.memoryMib = "1024"
        draft.minMemoryMib = "512"
        await loadCatalog()
      }
    }
  }

  @ViewBuilder private var imagePicker: some View {
    HStack {
      Picker("Boot image", selection: $draft.imageSha256) {
        Text("Choose an approved image").tag("")
        ForEach(catalog?.images ?? []) { image in
          Text(image.displayLabel).tag(image.imageSha256)
        }
      }
      .disabled(loadingCatalog || catalog?.images.isEmpty != false)
      if loadingCatalog {
        ProgressView().controlSize(.small)
      } else {
        Button {
          Task { await loadCatalog() }
        } label: {
          Label("Reload Images", systemImage: "arrow.clockwise").labelStyle(.iconOnly)
        }.help("Reload approved images")
      }
    }
    if let image = selectedImage {
      Text("\(image.accessLabel) · Minimum disk \(Formatting.mib(image.minDiskMib))")
        .font(.callout).foregroundStyle(.secondary)
    } else if let catalogFailure {
      Text(catalogFailure).foregroundStyle(.red).textSelection(.enabled)
    } else if catalog?.images.isEmpty == true {
      Text("No approved boot images are available. Ask the server administrator to add an image.")
        .foregroundStyle(.secondary)
    }
  }

  private func loadCatalog() async {
    loadingCatalog = true
    catalogFailure = nil
    catalog = nil
    draft.imageSha256 = ""
    defer { loadingCatalog = false }
    do {
      let loaded = try await model.loadImageCatalog(origin: origin)
      catalog = loaded
      if loaded.images.count == 1, let image = loaded.images.first {
        draft.imageSha256 = image.imageSha256
        if let disk = UInt64(draft.diskMib), disk < image.minDiskMib {
          draft.diskMib = String(image.minDiskMib)
        }
      }
    } catch {
      catalogFailure = error.detail
    }
  }

  private func create() {
    guard restriction == nil else { return }
    switch draft.build(
      requestId: UUID(), allowOwner: permissions.canChooseVmOwner, requireGuest: managed,
      catalog: catalog)
    {
    case .failure(let failure):
      issues = failure.messages
    case .success(let request):
      if model.submit(request, origin: origin) != nil {
        dismiss()
      } else {
        issues = [
          model.notices.last?.detail
            ?? "Couldn’t submit this request. Check Activity before retrying."
        ]
      }
    }
  }
}
