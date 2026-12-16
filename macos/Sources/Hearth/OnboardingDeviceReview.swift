import Foundation
import HearthCore
import SwiftUI

/// Capture the selected row, recipient and controller at review time. The
/// mutation coordinator checks the same route again when the CLI can launch.
struct OnboardingDeviceReview: Identifiable, Equatable {
  enum Action: Equatable {
    case invite(URL)
    case revoke
  }

  private struct Target: Equatable {
    let origin: MutationOrigin
    let serverName: String
    let pins: ServerIdentity
    let role: UserRole
    let device: DeviceSummary
    let listed: Bool
    let request: RpcRequest
  }

  private let target: Target
  var origin: MutationOrigin { target.origin }
  var serverName: String { target.serverName }
  var pins: ServerIdentity { target.pins }
  var role: UserRole { target.role }
  var device: DeviceSummary { target.device }
  var listed: Bool { target.listed }
  let action: Action
  var id: String { device.endpointId }

  var invitation: URL? {
    if case .invite(let output) = action { return output }
    return nil
  }

  @MainActor
  private static func validate(
    model: AppModel, origin: MutationOrigin?, device: DeviceSummary, inviting: Bool
  ) throws(RpcFailure) -> Target {
    guard let origin, origin == model.requestOrigin,
      let server = model.selectedServer, let pins = server.identity,
      let dashboard = model.dashboard, dashboard.canManageDevices
    else { throw .configuration("Refresh the original administrator dashboard to manage devices.") }
    guard let user = dashboard.users.first(where: { $0.userId == device.userId }),
      user.role.isRecognized, !device.revoked,
      EndpointIdentifier.normalize(device.endpointId) == device.endpointId
    else { throw .configuration("Choose an active device with a valid public endpoint ID.") }
    let existing = dashboard.devices.first { $0.endpointId == device.endpointId }
    let request: RpcRequest
    if inviting {
      guard user.ready && user.state == .active else {
        throw .configuration("Only a ready, active account can receive an invitation.")
      }
      guard existing == nil || existing == device else {
        throw .configuration(
          "This endpoint is already assigned or revoked. Review its row or use a new identity.")
      }
      guard existing == device || !device.label.isEmpty, device.label.utf8.count <= 80,
        device.label.rangeOfCharacter(from: .controlCharacters) == nil
      else { throw .configuration("Use a short, single-line device label.") }
      request = .enrollDevice(
        EnrollDeviceRequest(
          userId: device.userId, endpointId: device.endpointId, label: device.label))
    } else {
      guard existing == device else {
        throw .configuration("The device changed. Refresh and review it again before revoking.")
      }
      request = .revokeDevice(RevokeDeviceRequest(endpointId: device.endpointId))
    }
    _ = try model.routes.checkedRoute(request, origin: origin)
    return Target(
      origin: origin, serverName: server.name, pins: pins, role: user.role, device: device,
      listed: existing != nil, request: request)
  }

  @MainActor
  init(
    model: AppModel, origin: MutationOrigin?, device: DeviceSummary, action: Action
  ) throws(RpcFailure) {
    target = try Self.validate(
      model: model, origin: origin, device: device, inviting: action != .revoke)
    if case .invite(let invitation) = action {
      guard invitation.isFileURL, invitation.pathExtension.lowercased() == "json",
        !FileManager.default.fileExists(atPath: invitation.path)
      else { throw .configuration("Choose a new invitation filename ending in .json.") }
    }
    self.action = action
  }

  @MainActor
  static func prepareInvitation(
    model: AppModel, origin: MutationOrigin?, device: DeviceSummary, chooseOutput: () -> URL?
  ) throws(RpcFailure) -> Self? {
    let before = try validate(model: model, origin: origin, device: device, inviting: true)
    guard let url = chooseOutput() else { return nil }
    let review = try Self(model: model, origin: origin, device: device, action: .invite(url))
    guard before == review.target else {
      throw .configuration("The account or server changed. Review this invitation again.")
    }
    return review
  }

  @MainActor
  func confirm(using model: AppModel) async throws(RpcFailure) {
    guard try Self(model: model, origin: origin, device: device, action: action) == self
    else { throw .configuration("The account or server changed. Review this action again.") }
    _ = try await model.mutations.performMutation(
      target.request, origin: origin, invitationOutput: invitation)
  }
}

struct OnboardingDeviceSheet: View {
  @Environment(AppModel.self) private var model
  @Environment(\.dismiss) private var dismiss
  let review: OnboardingDeviceReview
  let didApprove: () -> Void
  @State private var sending = false
  @State private var completed = false
  @State private var failure: RpcFailure?

  private var title: String {
    if review.action == .revoke { return "Revoke Device" }
    return review.listed ? "Export Invitation" : "Approve and Export"
  }

  var body: some View {
    VStack(alignment: .leading, spacing: 14) {
      Text(completed ? "Invitation Saved" : title).font(.title2.bold())
      Form {
        Section(review.serverName) {
          OnboardingPublicID(title: "Server ID", value: review.pins.serverId)
          LabeledContent("Environment", value: review.pins.environment)
            .font(.callout.monospaced())
          LabeledContent("Account") {
            Text(review.device.userId)
            RoleBadge(role: review.role)
          }
          LabeledContent("Device", value: review.device.label.isEmpty ? "Unnamed device" : review.device.label)
          OnboardingPublicID(title: "Endpoint ID", value: review.device.endpointId)
          if let invitation = review.invitation {
            LabeledContent("Invitation", value: invitation.path).textSelection(.enabled)
          }
        }
        if let failure {
          FailureBox(title: failure.title, detail: failure.detail)
          if review.invitation != nil {
            Text(
              "Check Devices and Pending Requests before trying again. A pending retry only enrolls the device. Export a new invitation from its row after approval."
            )
          }
        } else if completed {
          Text(
            "Send the invitation file to this device’s owner. Verify the server ID with them through a separate trusted channel."
          )
        } else if review.invitation != nil {
          Text(
            "Confirm the full endpoint ID with the owner. This device will have \(review.role.isAdmin ? "administrator" : "member") access as \(review.device.userId) on \(review.serverName). Only this device can use the invitation."
          )
        } else {
          Text(
            "This device will lose access to \(review.serverName). A revoked endpoint cannot be used again."
          )
          if review.device.endpointId == review.pins.deviceId {
            Label(
              "This is your current administrator device.", systemImage: "exclamationmark.triangle"
            )
            .foregroundStyle(.orange)
          }
        }
      }
      .formStyle(.grouped)
      HStack {
        Button(completed || failure != nil ? "Close" : "Cancel", role: .cancel) { dismiss() }
          .keyboardShortcut(.cancelAction).disabled(sending)
        Spacer()
        if sending { ProgressView().controlSize(.small) }
        if !completed && failure == nil {
          Button(title, role: review.action == .revoke ? .destructive : nil) { confirm() }
            .buttonStyle(.borderedProminent)
            .disabled(sending)
        }
      }
    }
    .padding(20)
    .frame(width: 610, height: 510)
    .interactiveDismissDisabled(sending)
  }

  private func confirm() {
    guard !sending else { return }
    sending = true
    Task {
      defer { sending = false }
      do throws(RpcFailure) {
        try await review.confirm(using: model)
        if review.action == .revoke {
          dismiss()
        } else {
          completed = true
          didApprove()
        }
      } catch { failure = error }
    }
  }
}
