import AppKit
import HearthCore
import SwiftUI
import UniformTypeIdentifiers

struct OnboardingPublicID: View {
  let title: String
  let value: String

  var body: some View {
    LabeledContent(title) {
      Text(value).font(.caption.monospaced()).textSelection(.enabled)
        .fixedSize(horizontal: false, vertical: true)
      Button {
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(value, forType: .string)
      } label: {
        Label("Copy \(title)", systemImage: "doc.on.doc").labelStyle(.iconOnly)
      }
      .buttonStyle(.borderless)
      .help("Copy \(title)")
    }
  }
}

@MainActor
enum OnboardingFiles {
  static func save(_ name: String, message: String, json: Bool = true) -> URL? {
    let panel = NSSavePanel()
    panel.message = message
    panel.nameFieldStringValue = name
    panel.canCreateDirectories = true
    panel.isExtensionHidden = false
    if json {
      panel.allowedContentTypes = [.json]
    } else {
      // Private device keys belong in a local folder, away from shared documents.
      panel.directoryURL = URL.applicationSupportDirectory
    }
    return panel.runModal() == .OK ? panel.url : nil
  }

  static func open(_ message: String, json: Bool) -> URL? {
    let panel = NSOpenPanel()
    panel.message = message
    panel.resolvesAliases = false
    panel.canChooseDirectories = false
    panel.allowsMultipleSelection = false
    if json {
      panel.allowedContentTypes = [.json]
    } else {
      panel.directoryURL = URL.applicationSupportDirectory
    }
    return panel.runModal() == .OK ? panel.url : nil
  }
}

struct OnboardingSheet: View {
  @Environment(AppModel.self) private var model
  @Environment(\.dismiss) private var dismiss
  let settings: AppSettings
  let revision: UUID
  let didRegister: () -> Void
  @State private var device: OnboardingIdentity?
  @State private var invitation: URL?
  @State private var serverPin = ""
  @State private var serverName = ""
  @State private var profile: OnboardingProfile?
  @State private var busy = false
  @State private var failure: RpcFailure?

  var body: some View {
    VStack(alignment: .leading, spacing: 12) {
      Text(profile == nil ? "Set Up This Mac" : "Review Server Profile")
        .font(.title2.bold())
      Form {
        if let profile {
          review(profile)
        } else {
          identitySection
          if device != nil { invitationSection }
        }
        if let failure { FailureBox(title: failure.title, detail: failure.detail) }
        if model.settingsRevision != revision {
          Text("Settings changed. Close setup and revert to the latest settings before continuing.")
            .foregroundStyle(.orange)
        }
      }
      .formStyle(.grouped)
      .disabled(busy || model.settingsRevision != revision)
      HStack {
        Button("Close", role: .cancel) { dismiss() }.keyboardShortcut(.cancelAction)
          .disabled(busy)
        Spacer()
        if busy { ProgressView().controlSize(.small) }
        if let profile {
          Button("Trust and Add Server") { register(profile) }
            .buttonStyle(.borderedProminent)
            .disabled(
              busy || model.settingsRevision != revision
                || serverName.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
        } else if let device, let invitation {
          Button("Verify and Save Profile…") { join(device, invitation: invitation) }
            .buttonStyle(.borderedProminent)
            .disabled(
              busy || model.settingsRevision != revision
                || EndpointIdentifier.normalize(serverPin) == nil)
        }
      }
    }
    .padding(20)
    .frame(width: 620, height: 550)
    .interactiveDismissDisabled(busy)
  }

  private var identitySection: some View {
    Section("1. Device identity") {
      Text(
        "Keep the identity file private on this Mac. Your administrator only needs the public endpoint ID."
      )
      .fixedSize(horizontal: false, vertical: true)
      HStack {
        Button("Create Identity…") { selectIdentity(create: true) }
        Button("Use Existing Identity…") { selectIdentity(create: false) }
      }
      if let device {
        LabeledContent("Identity file", value: device.url.lastPathComponent).help(device.url.path)
        OnboardingPublicID(title: "Public endpoint ID", value: device.endpointId)
        Text(
          "You can close setup while waiting for approval. Choose this identity again when you receive an invitation."
        )
        .font(.caption).foregroundStyle(.secondary)
      }
    }
  }

  private var invitationSection: some View {
    Section("2. Join a server") {
      HStack {
        Button("Choose Invitation…") {
          if let url = OnboardingFiles.open("Choose the invitation for this Mac", json: true) {
            invitation = url
            failure = nil
          }
        }
        if let invitation {
          Text(invitation.lastPathComponent).lineLimit(1).help(invitation.path)
        }
      }
      TextField("Server ID", text: $serverPin, prompt: Text("64 hexadecimal digits"))
        .font(.body.monospaced()).autocorrectionDisabled()
      Text(
        "Verify the server ID with your administrator through a separate trusted channel. Hearth connects to check the account assigned to this device before saving a new profile."
      )
      .font(.caption).foregroundStyle(.secondary)
    }
  }

  private func review(_ profile: OnboardingProfile) -> some View {
    Section("Verified invitation") {
      TextField("Server name", text: $serverName, prompt: Text("Home lab"))
      LabeledContent("Account", value: profile.userId)
      OnboardingPublicID(title: "Server ID", value: profile.identity.serverId)
      LabeledContent("Environment", value: profile.identity.environment)
        .font(.callout.monospaced()).textSelection(.enabled)
      OnboardingPublicID(title: "Device ID", value: profile.identity.deviceId)
      LabeledContent("Saved profile", value: profile.url.path).textSelection(.enabled)
      Text(
        "Check these details before trusting this server. Hearth verifies all three IDs on every request. Closing leaves the saved profile on disk without registering it."
      )
      .font(.caption).foregroundStyle(.secondary)
    }
  }

  private func selectIdentity(create: Bool) {
    let url =
      create
      ? OnboardingFiles.save(
        "hearth-device.key", message: "Save a new private identity on this Mac", json: false)
      : OnboardingFiles.open("Choose your local Hearth identity file", json: false)
    guard let url else { return }
    run { () async throws(RpcFailure) in
      let selected = try await model.registry.client.deviceIdentity(
        at: url, create: create, settings: settings)
      if selected != device {
        invitation = nil
        serverPin = ""
      }
      device = selected
    }
  }

  private func join(_ device: OnboardingIdentity, invitation: URL) {
    guard
      let url = OnboardingFiles.save(
        "hearth-profile.json", message: "Save a new profile for this server")
    else { return }
    let model = model
    let revision = revision
    run { () async throws(RpcFailure) in
      let joined = try await model.registry.client.join(
        identity: device, invitation: invitation, expectedServer: serverPin, output: url,
        settings: settings, shouldLaunch: { await model.settingsRevision == revision })
      serverName = url.deletingPathExtension().lastPathComponent
      profile = joined
    }
  }

  private func run(_ work: @escaping @MainActor () async throws(RpcFailure) -> Void) {
    guard !busy, model.settingsRevision == revision else { return }
    busy = true
    failure = nil
    Task {
      defer { busy = false }
      do throws(RpcFailure) { try await work() } catch { failure = error }
    }
  }

  private func register(_ profile: OnboardingProfile) {
    do throws(RpcFailure) {
      let updated = try profile.addingServer(named: serverName, to: settings)
      guard model.applySettings(updated, expectedRevision: revision) else {
        throw .configuration("Settings changed. Reopen setup to review this server again.")
      }
      didRegister()
      dismiss()
    } catch { failure = error }
  }
}
