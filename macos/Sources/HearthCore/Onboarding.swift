import Foundation

/// Only the Rust CLI opens the key. Keep its location and public ID together
/// while the user waits for an invitation or selects a previously created key.
public struct OnboardingIdentity: Hashable, Sendable {
  public let url: URL
  public let endpointId: String
}

public struct OnboardingProfile: Hashable, Sendable {
  public let url: URL
  public let userId: String
  public let identity: ServerIdentity

  /// Register exactly the pins displayed during review. Re-inspecting and
  /// trusting a different file after confirmation could silently change them.
  public func addingServer(named name: String, to settings: AppSettings) throws(RpcFailure)
    -> AppSettings
  {
    let server = ServerProfile(
      name: name.trimmingCharacters(in: .whitespacesAndNewlines), profilePath: url.path,
      identity: identity)
    guard
      !settings.servers.contains(where: { $0.canonicalProfilePath == server.canonicalProfilePath })
    else { throw .configuration("This profile path is already in Settings.") }
    var updated = settings
    updated.servers.append(server)
    updated.selectedServerId = server.id
    _ = try updated.configuration(requirePinnedIdentity: true)
    return updated
  }
}

private struct IdentityOutput: Decodable {
  let endpoint_id: String
}

private struct InvitationOutput: Decodable {
  let invitation: String?
  let profile: String?
  let server_id: String
  let environment: String
  let endpoint_id: String
  let user_id: String

  // Successful CLI commands emit a flat receipt. Controller rejections keep
  // the RPC envelope so the ledger can distinguish refusal from a lost reply.
  static func decode(_ result: ProcessResult) throws(RpcFailure) -> Self {
    guard !result.stdoutOverflowed else { throw .outputTooLarge }
    if let response = try? JSONDecoder().decode(ResponseEnvelope<Self>.self, from: result.stdout),
      case .failure(let error) = response.outcome
    {
      throw .server(error)
    }
    let data = try RpcClient.commandOutput(result)
    guard let receipt = try? JSONDecoder().decode(Self.self, from: data) else {
      throw .malformedResponse("Hearth did not return a valid invitation receipt.")
    }
    return receipt
  }
}

private func localPath(_ url: URL) throws(RpcFailure) -> String {
  guard url.isFileURL, url.path.hasPrefix("/"), !url.path.contains("\0"),
    !url.hasDirectoryPath
  else { throw .configuration("Choose a local file.") }
  return url.path
}

private func newJSONPath(_ url: URL) throws(RpcFailure) -> String {
  let path = try localPath(url)
  guard url.pathExtension.lowercased() == "json", !FileManager.default.fileExists(atPath: path)
  else { throw .configuration("Choose a new .json file. Hearth never replaces existing files.") }
  return path
}

extension RpcClient {
  private func onboardingCommand(_ arguments: [String], settings: AppSettings) throws(RpcFailure)
    -> ProcessInvocation
  {
    if let issue = settings.deviceSetupIssue { throw .configuration(issue) }
    return ProcessInvocation(
      executableURL: URL(fileURLWithPath: settings.executablePath).standardizedFileURL,
      arguments: arguments, standardInput: Data(), environment: environment,
      limits: ProcessLimits(stdoutLimit: 64 * 1024, timeout: TimeInterval(settings.clampedTimeout)))
  }

  public func deviceIdentity(at url: URL, create: Bool, settings: AppSettings)
    async throws(RpcFailure) -> OnboardingIdentity
  {
    let path = try localPath(url)
    let command = try onboardingCommand(
      ["identity", create ? "new" : "show", "--path", path], settings: settings)
    let data = try await runLocal(command)
    guard let response = try? JSONDecoder().decode(IdentityOutput.self, from: data),
      let endpoint = EndpointIdentifier.normalize(response.endpoint_id)
    else { throw .malformedResponse("Hearth did not return a valid public endpoint ID.") }
    return OnboardingIdentity(url: url, endpointId: endpoint)
  }

  public func join(
    identity: OnboardingIdentity, invitation: URL, expectedServer: String, output: URL,
    settings: AppSettings, shouldLaunch: (@Sendable () async -> Bool)? = nil
  ) async throws(RpcFailure) -> OnboardingProfile {
    guard let pin = EndpointIdentifier.normalize(expectedServer) else {
      throw .configuration(
        "Get the 64-digit hexadecimal server ID directly from your administrator.")
    }
    let path = try newJSONPath(output)
    let command = try onboardingCommand(
      [
        "join", "--identity", try localPath(identity.url), "--invitation",
        try localPath(invitation),
        "--expected-server", pin, "--output", path,
      ], settings: settings)
    // Join connects to verify the assigned account. Share the same endpoint
    // queue as dashboard refreshes and mutations using this key.
    let result = try await runQueued(
      command, deviceId: identity.endpointId, isMutation: false, shouldLaunch: shouldLaunch)
    let receipt = try InvitationOutput.decode(result)
    guard receipt.profile == path, receipt.server_id == pin,
      receipt.endpoint_id == identity.endpointId,
      DraftValidation.isValidUserId(receipt.user_id)
    else {
      throw .malformedResponse("The joined profile does not match this device and server.")
    }
    let inspected = try await profileIdentity(
      configuration: RpcConfiguration(
        executableURL: command.executableURL, profilePath: path, limits: command.limits))
    guard inspected.serverId == pin, inspected.environment == receipt.environment,
      inspected.deviceId == identity.endpointId
    else { throw .configuration("The saved profile differs from the verified invitation.") }
    return OnboardingProfile(url: output, userId: receipt.user_id, identity: inspected)
  }

  /// The ledger stores the exact enrollment, never a filesystem authorization.
  /// A manual retry can replay the enrollment RPC. Export requires a new review.
  func invite(
    _ device: EnrollDeviceRequest, output: URL, configuration: RpcConfiguration,
    onState: (@Sendable (RpcSendState) async -> Void)?,
    shouldLaunch: (@Sendable () async -> Bool)?
  ) async throws(RpcFailure) -> MutationAcknowledgement {
    guard let pins = configuration.expectedIdentity, pins.isValid,
      EndpointIdentifier.normalize(device.endpointId) == device.endpointId,
      DraftValidation.isValidUserId(device.userId),
      device.label.utf8.count <= 80,
      device.label.rangeOfCharacter(from: .controlCharacters) == nil
    else { throw .configuration("Review the administrator profile and device details again.") }
    let path = try newJSONPath(output)
    let label =
      device.label.isEmpty || device.label.hasPrefix("-")
      ? ["--label=\(device.label)"] : ["--label", device.label]
    let arguments =
      ["--profile", configuration.profilePath] + pins.arguments
      + [
        "invite", "--user-id", device.userId, "--endpoint-id", device.endpointId,
      ] + label + ["--output", path]
    let command = ProcessInvocation(
      executableURL: configuration.executableURL, arguments: arguments, standardInput: Data(),
      environment: environment, limits: configuration.limits)
    let result = try await runQueued(
      command, deviceId: pins.deviceId, isMutation: true, onState: onState,
      shouldLaunch: shouldLaunch)
    let receipt = try InvitationOutput.decode(result)
    guard receipt.invitation == path, receipt.server_id == pins.serverId,
      receipt.environment == pins.environment, receipt.endpoint_id == device.endpointId,
      receipt.user_id == device.userId
    else {
      throw .malformedResponse(
        "The invitation receipt differs from the reviewed device or server. Check enrollment before sharing any file."
      )
    }
    return .updated(true)
  }
}
