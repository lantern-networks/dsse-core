import Foundation

// Only signature/origin/session-validated requests may enter this queue. It
// schedules presentation, never authorization. Distinct requests are deferred,
// not discarded by a session-wide cooldown; duplicates never reopen a tab.
//
// ★ ONE TAB FOR ONE SIGN-IN (2026-11-25, seen on a real Mac). A browser opens two connections to one site at once;
// each is held, and each became its own request, so one page opened two step-up tabs. A grant is matched by
// organization, device, destination, IdP and assurance, not by request — one sign-in releases every held flow
// that shares them. So a request that arrives together with another for the same sign-in (within `burstWindow`
// of it) is answered by that one's tab and opens none. Later requests — a challenge after a revocation, a retry
// after a wait that expired — still open their own tab, whether or not the earlier result ever arrived.
public struct DsseAuthBrowserLaunchQueue: Sendable {
    private struct Entry: Sendable {
        let id: String
        let ceremony: String
        let received: TimeInterval
        var attempted = false
    }
    /// How close together two requests for the same sign-in must arrive to be one. A browser's parallel
    /// connections to one page arrive within a fraction of a second; 30 s is the Windows agent's window for the
    /// same thing (`-stepup-coalesce`), so both platforms open one page for one burst.
    public static let burstWindow: TimeInterval = 30
    private var entries: [Entry] = []
    private var lastAttempt: TimeInterval?
    public init() {}

    /// A request with no ceremony to share is its own.
    public mutating func enqueue(id: String, uptime: TimeInterval) -> Bool {
        enqueue(id: id, ceremony: "", uptime: uptime)
    }

    /// - Parameter ceremony: what one sign-in satisfies (``ceremonyKey(for:)``); empty means this request only.
    public mutating func enqueue(id: String, ceremony: String, uptime: TimeInterval) -> Bool {
        guard valid(uptime), !id.isEmpty else { return false }
        prune(uptime)
        guard entries.count < 32, !entries.contains(where: { $0.id == id }) else { return false }
        let answered = !ceremony.isEmpty && entries.contains {
            $0.ceremony == ceremony && uptime >= $0.received && uptime - $0.received < Self.burstWindow
        }
        // Kept, marked as already opened: it is not opened again, and a duplicate of it is still recognised.
        entries.append(Entry(id: id, ceremony: ceremony, received: uptime, attempted: answered))
        return true
    }

    /// What one sign-in satisfies, read from a validated start URL: the portal, the destination, the IdP and
    /// assurance asked for, and the organization and device. The request id and its times are left out.
    public static func ceremonyKey(for url: URL) -> String {
        guard let items = URLComponents(url: url, resolvingAgainstBaseURL: false)?.queryItems else { return "" }
        // A sign-in asked for with max_age=0 answers the one connection that is waiting on it and no other: the
        // grant it produces is not one a second connection can use. Two of them to the same destination are two
        // sign-ins, each with its own page — shared, the second was marked as opened, was released by nothing,
        // and waited out its time unless the person found the page by hand.
        if items.contains(where: { $0.name == "max_age" && $0.value == "0" }) { return "" }
        let names = ["portal_origin", "return_to", "idp", "acr", "tenant", "device"]
        return names.map { name in
            let values = items.filter { $0.name == name }.compactMap(\.value)
            return name + "=" + (values.count == 1 ? values[0] : "")
        }.joined(separator: "&")
    }

    public mutating func next(uptime: TimeInterval) -> String? {
        guard valid(uptime) else { return nil }
        prune(uptime)
        if let lastAttempt, uptime < lastAttempt || uptime - lastAttempt < 2 { return nil }
        guard let index = entries.firstIndex(where: { !$0.attempted }) else { return nil }
        entries[index].attempted = true
        lastAttempt = uptime
        return entries[index].id
    }

    // Explicit user selection must not be followed by a duplicate automatic tab.
    // A failed OS browser launch is also an attempt; retries remain user driven.
    public mutating func markAttempted(id: String, uptime: TimeInterval) {
        guard valid(uptime), let index = entries.firstIndex(where: { $0.id == id }) else { return }
        entries[index].attempted = true
        lastAttempt = uptime
    }

    public mutating func remove(id: String) {
        entries.removeAll { $0.id == id }
    }

    private func valid(_ uptime: TimeInterval) -> Bool { uptime.isFinite && uptime >= 0 }
    private mutating func prune(_ uptime: TimeInterval) {
        entries.removeAll { uptime < $0.received || uptime - $0.received >= 120 }
    }
}
