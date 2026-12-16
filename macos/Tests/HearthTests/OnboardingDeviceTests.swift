import Foundation
import HearthCore
import Testing

@testable import Hearth

private let pins = ServerIdentity(
  serverId: String(repeating: "a", count: 64), environment: String(repeating: "b", count: 32),
  deviceId: String(repeating: "c", count: 64))
private let recipient = DeviceSummary(
  endpointId: String(repeating: "d", count: 64), userId: "sam", label: "Home laptop", revoked: false
)
private let enrollment = RpcRequest.enrollDevice(
  EnrollDeviceRequest(
    userId: recipient.userId, endpointId: recipient.endpointId, label: recipient.label))

private actor DeviceRunner: ProcessRunning {
  let ledger: LedgerStore
  let loseReply: Bool
  private(set) var writes: [ProcessInvocation] = []
  private(set) var recorded: [PendingMutation] = []

  init(ledger: LedgerStore, loseReply: Bool) {
    self.ledger = ledger
    self.loseReply = loseReply
  }

  func run(_ invocation: ProcessInvocation) async throws(ProcessRunFailure) -> ProcessResult {
    let invite = invocation.arguments.contains("invite")
    if !invite {
      let rpc = try? JSONDecoder().decode(RpcRequest.self, from: invocation.standardInput)
      guard rpc?.isMutation == true else { throw .timedOut }  // Automatic dashboard refresh.
    }
    writes.append(invocation)
    recorded = (try? ledger.load().entries) ?? []
    if invite && loseReply { throw .timedOut }
    let response =
      invite
      ? """
      {"invitation":"\(invocation.arguments.last!)","server_id":"\(pins.serverId)",
       "environment":"\(pins.environment)","endpoint_id":"\(recipient.endpointId)","user_id":"sam"}
      """
      : #"{"ok":true,"result":{"updated":true}}"#
    return ProcessResult(
      terminationStatus: 0, terminatedBySignal: false,
      stdout: Data(response.utf8), stderr: Data())
  }
}

@MainActor
private final class DeviceFixture {
  let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
  let suite = "Hearth.onboarding.\(UUID().uuidString)"
  let model: AppModel
  let server: ServerProfile
  let runner: DeviceRunner
  var output: URL { directory.appendingPathComponent("invitation.json") }
  var session: ServerSession { model.sessions[server.id]! }

  init(loseReply: Bool = false) throws {
    try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
    let profile = directory.appendingPathComponent("admin.json")
    try Data().write(to: profile)
    server = ServerProfile(
      name: "Home", profilePath: profile.path, identity: pins, expectedBackend: .managed)
    var settings = AppSettings(executablePath: "/usr/bin/true")
    settings.servers = [server, ServerProfile(name: "Second server")]
    settings.selectedServerId = server.id
    let store = SettingsStore(suiteName: suite)
    store.save(settings)
    let ledger = LedgerStore(fileURL: directory.appendingPathComponent("pending.json"))
    runner = DeviceRunner(ledger: ledger, loseReply: loseReply)
    model = AppModel(client: RpcClient(runner: runner), settingsStore: store, ledgerStore: ledger)
    let admin = User(
      userId: "admin", role: .admin, budgetMib: 8192, minMemoryBudgetMib: 256,
      maxMemoryBudgetMib: 4096, maxCores: 4, maxVms: 2, ready: true)
    var member = admin
    member.userId = recipient.userId
    member.role = .member
    session.dashboard = DashboardResult(
      identity: admin, users: [admin, member],
      budget: Budget(
        budgetMib: 8192, allocatedMib: 0, remainingMib: 8192, minMemoryAllocatedMib: 0,
        memoryAllocatedMib: 0, coresAllocated: 0),
      vms: [], operations: [], environment: pins.environment, backend: .managed,
      capabilities: ["manage_devices"])
  }

  func reviewInvitation() throws -> OnboardingDeviceReview {
    try OnboardingDeviceReview(
      model: model, origin: model.requestOrigin, device: recipient, action: .invite(output))
  }

  func clean() {
    model.cancelAllRefreshes()
    UserDefaults(suiteName: suite)?.removePersistentDomain(forName: suite)
    try? FileManager.default.removeItem(at: directory)
  }
}

@MainActor
@Suite("Onboarding administrator review and persistence")
struct OnboardingDeviceTests {
  @Test func approvalRecordsOnePinnedEnrollmentBeforeLaunchingInvite() async throws {
    let f = try DeviceFixture()
    defer { f.clean() }
    let review = try f.reviewInvitation()
    #expect(review.role == .member)
    #expect(f.model.ledger.entries.isEmpty)
    try await review.confirm(using: f.model)
    let recorded = try #require(await f.runner.recorded.first)
    #expect(recorded.request == enrollment)
    #expect(recorded.serverId == f.server.id && recorded.identity == pins)
    #expect(recorded.attempts == 1)
    #expect(f.model.ledger.entries.isEmpty)
    let writes = await f.runner.writes
    #expect(writes.count == 1)
    #expect(writes.first?.arguments.contains("invite") == true)
    #expect(writes.first?.arguments.last == f.output.path)
  }

  @Test(arguments: ["selected", "executable", "role", "capability", "inactive", "revoked", "file"])
  func staleReviewCannotRetargetOrWrite(field: String) async throws {
    let f = try DeviceFixture()
    defer { f.clean() }
    let review = try f.reviewInvitation()
    switch field {
    case "selected": f.model.selectServer(f.model.settings.servers[1].id)
    case "executable":
      var settings = f.model.settings
      settings.executablePath = "/usr/bin/false"
      f.model.applySettings(settings)
    case "role": f.session.dashboard?.users[1].role = .admin
    case "capability": f.session.dashboard?.capabilities = []
    case "inactive": f.session.dashboard?.users[1].state = .deleted
    case "revoked":
      f.session.dashboard?.devices = [
        DeviceSummary(
          endpointId: recipient.endpointId, userId: recipient.userId, label: recipient.label,
          revoked: true)
      ]
    case "file": try Data().write(to: f.output)
    default: break
    }
    do {
      try await review.confirm(using: f.model)
      Issue.record("Stale review was accepted")
    } catch {}
    #expect(await f.runner.writes.isEmpty)
    #expect(f.model.ledger.entries.isEmpty)
  }

  @Test func unknownOutcomeRetainsEnrollmentAndRetryDoesNotRepeatExport() async throws {
    let f = try DeviceFixture(loseReply: true)
    defer { f.clean() }
    let dashboard = f.session.dashboard
    let review = try f.reviewInvitation()
    do {
      try await review.confirm(using: f.model)
      Issue.record("Expected a lost reply")
    } catch { #expect(error == .timedOut(seconds: 60)) }
    let saved = try #require(f.model.ledger.entries.first)
    #expect(saved.phase == .indeterminate && saved.request == enrollment)
    #expect(saved.identity == pins)
    f.session.dashboard = dashboard
    f.model.retry(saved.id)
    for _ in 0..<200 {
      if !f.model.isMutationInFlight(saved.id) { break }
      try await Task.sleep(for: .milliseconds(5))
    }
    let calls = await f.runner.writes
    #expect(calls.count == 2)
    let retry = try #require(calls.last)
    #expect(retry.arguments.last == "rpc")
    #expect(!retry.arguments.contains(f.output.path))
    #expect(try JSONDecoder().decode(RpcRequest.self, from: retry.standardInput) == enrollment)
    #expect(f.model.ledger.entries.isEmpty)
  }

  @Test func revokeOnlyTheSelectedActiveDevice() async throws {
    let f = try DeviceFixture()
    defer { f.clean() }
    let origin = f.model.requestOrigin
    #expect(throws: RpcFailure.self) {
      try OnboardingDeviceReview(model: f.model, origin: origin, device: recipient, action: .revoke)
    }
    f.session.dashboard?.devices = [recipient]
    let review = try OnboardingDeviceReview(
      model: f.model, origin: origin, device: recipient, action: .revoke)
    try await review.confirm(using: f.model)
    let call = try #require(await f.runner.writes.first)
    #expect(call.arguments.last == "rpc")
    #expect(
      try JSONDecoder().decode(RpcRequest.self, from: call.standardInput)
        == .revokeDevice(RevokeDeviceRequest(endpointId: recipient.endpointId)))
    #expect(f.model.ledger.entries.isEmpty)
  }

  @Test func onlyExistingUnnamedDevicesCanExportWithAnEmptyLabel() async throws {
    let f = try DeviceFixture()
    defer { f.clean() }
    let unnamed = DeviceSummary(
      endpointId: recipient.endpointId, userId: recipient.userId, label: "", revoked: false)
    var panels = 0
    func review() throws -> OnboardingDeviceReview? {
      try OnboardingDeviceReview.prepareInvitation(
        model: f.model, origin: f.model.requestOrigin, device: unnamed
      ) {
        panels += 1
        return f.output
      }
    }
    #expect(throws: RpcFailure.self) { try review() }
    f.session.dashboard?.devices = [recipient]
    #expect(throws: RpcFailure.self) { try review() }
    #expect(panels == 0)
    f.session.dashboard?.devices = [unnamed]
    let approved = try #require(try review())
    #expect(approved.listed && panels == 1)
    try await approved.confirm(using: f.model)
    #expect(await f.runner.writes.first?.arguments.contains("--label=") == true)
  }

  @Test func changedRoleWhileChoosingDestinationInvalidatesInvitation() throws {
    let f = try DeviceFixture()
    defer { f.clean() }
    #expect(throws: RpcFailure.self) {
      try OnboardingDeviceReview.prepareInvitation(
        model: f.model, origin: f.model.requestOrigin, device: recipient
      ) {
        f.session.dashboard?.users[1].role = .admin
        return f.output
      }
    }
  }

  @Test func reexportRequiresSameAccountAndLabelAsListedDevice() async throws {
    let f = try DeviceFixture()
    defer { f.clean() }
    f.session.dashboard?.devices = [recipient]
    let review = try f.reviewInvitation()
    #expect(review.listed)
    let changed = DeviceSummary(
      endpointId: recipient.endpointId, userId: "admin",
      label: "Other account", revoked: false)
    #expect(throws: RpcFailure.self) {
      try OnboardingDeviceReview(
        model: f.model, origin: f.model.requestOrigin, device: changed,
        action: .invite(f.output))
    }
    try await review.confirm(using: f.model)
    #expect(await f.runner.writes.count == 1)
  }
}
