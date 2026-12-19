package managed

import (
	"encoding/hex"
	"time"
)

// A PC can offer sessions that follow its Windows screen, also while it is locked and before anybody has signed in. Such a
// registration says with each poll whether a new session may begin, and under which number. The number goes up with everything
// that matters at the PC, so a session asked for under an earlier one can never begin. Registrations and requests without the
// payload below are the older kind, and neither kind ever serves the other.
const (
	staffTunnelConsolePayload   = "frontera_console_v1"
	staffTunnelConsoleFreshness = 3 * time.Second
	staffTunnelConsoleChecking  = "checking"
	staffTunnelConsolePrelogon  = "prelogon"
	staffTunnelConsoleLocked    = "locked"
	staffTunnelConsoleDesktop   = "desktop" // Open, and it may be shown. One that may not is "ordinary".
	staffTunnelConsoleStarting  = "starting"
	staffTunnelConsoleActive    = "active"
	staffTunnelConsoleCleanup   = "cleanup"
)

// staffTunnelConsoleReport is the last thing that the PC has said about itself.
type staffTunnelConsoleReport struct {
	state    string
	revision uint64
	sequence uint64
	at       time.Time
}

func (r staffTunnelConsoleReport) admits() bool { return staffTunnelConsoleAdmits(r.state) }

func staffTunnelConsoleAdmits(state string) bool {
	return state == staffTunnelConsolePrelogon || state == staffTunnelConsoleLocked || state == staffTunnelConsoleDesktop
}

func (r staffTunnelConsoleReport) fresh(now time.Time) bool {
	return r.sequence != 0 && !now.Before(r.at) && now.Sub(r.at) < staffTunnelConsoleFreshness
}

func validStaffTunnelConsoleState(state string) bool {
	switch state {
	case staffTunnelConsoleChecking, "paused", staffTunnelConsolePrelogon, staffTunnelConsoleLocked, staffTunnelConsoleDesktop, "ordinary", "unverified",
		"remote", "multiple", "unsupported", staffTunnelConsoleStarting, staffTunnelConsoleActive, staffTunnelConsoleCleanup, "unavailable":
		return true
	default:
		return false
	}
}

func staffTunnelPayload(console bool) string {
	if console {
		return staffTunnelConsolePayload
	}
	return ""
}

// acceptConsoleReportLocked takes one report in order. A session that has not begun yet ends with the number it was asked for, or
// when the PC says that it may not begin, or is busy with another one. It has begun when the PC says so and names it, which is later
// than its keys. From then on it asks for its own authority elsewhere.
func (h *StaffTunnelHandler) acceptConsoleReportLocked(now time.Time, req staffTunnelRequest) (staffTunnelRetireWork, bool) {
	last := h.online.report
	if req.reportSeq <= last.sequence || req.admissionRevision < last.revision {
		return staffTunnelRetireWork{}, false
	}
	h.online.report = staffTunnelConsoleReport{state: req.consoleState, revision: req.admissionRevision, sequence: req.reportSeq, at: now}
	cur := h.attempt
	if cur == nil || !cur.console || cur.enrollment != h.online.enrollment || cur.begun {
		return staffTunnelRetireWork{}, true
	}
	same, named := cur.admissionRevision == req.admissionRevision, cur.id == req.attempt
	switch {
	case req.consoleState == staffTunnelConsoleActive && named && cur.hostRegistered():
		cur.begun = true
		return staffTunnelRetireWork{}, true
	case req.consoleState == staffTunnelConsoleStarting && named && same,
		h.online.report.admits() && same && !cur.heard && cur.phase <= attemptPhaseLaunch: // It may not have heard of it yet.
		cur.heard = cur.heard || named
		return staffTunnelRetireWork{}, true
	}
	return h.detachAttemptLocked(now, true), true
}

// voidConsoleReportLocked is called when a session ends, however far it got. What the PC said before that lets nobody in any more.
func (h *StaffTunnelHandler) voidConsoleReportLocked(ended *staffTunnelAttempt) {
	if ended.console && h.online != nil {
		h.online.report.at = time.Time{}
	}
}

// consoleStateLocked is the one answer to whether a session may begin, for Milepost's page and for its request alike.
func (h *StaffTunnelHandler) consoleStateLocked(now time.Time) (state string, ready bool) {
	switch {
	case h.attempt != nil && h.attempt.begun:
		return staffTunnelConsoleActive, false
	case h.attempt != nil:
		return staffTunnelConsoleStarting, false
	case h.registrationSettlingLocked() || h.destinationIdle != nil:
		return staffTunnelConsoleCleanup, false
	case !h.online.report.fresh(now):
		return staffTunnelConsoleChecking, false
	default:
		return h.online.report.state, h.online.report.admits()
	}
}

func (h *StaffTunnelHandler) consoleStatusLocked(now time.Time) staffTunnelResponse {
	state, ready := h.consoleStateLocked(now)
	resp := staffTunnelResponse{
		State:             "waiting",
		Payload:           staffTunnelConsolePayload,
		ConsoleState:      state,
		AdmissionRevision: h.online.report.revision,
	}
	if ready {
		resp.State = "ready"
		resp.Binding = hex.EncodeToString(h.online.enrollment.DeviceKeyHash[:])
	}
	return resp
}

// takeConsoleFields checks what belongs to this payload alone and takes it out, so that everything else is checked as ever.
func takeConsoleFields(req staffTunnelRequest, resp *staffTunnelResponse) (staffTunnelResponse, bool) {
	taken := staffTunnelResponse{
		Payload:           resp.Payload,
		ConsoleState:      resp.ConsoleState,
		AdmissionRevision: resp.AdmissionRevision,
		ReportSeq:         resp.ReportSeq,
	}
	resp.Payload, resp.ConsoleState, resp.AdmissionRevision, resp.ReportSeq = "", "", 0, 0
	if resp.CandidateSHA256 != "" {
		return staffTunnelResponse{}, false
	}
	none := taken == (staffTunnelResponse{})
	if resp.Registration != nil && (resp.Registration.Payload != staffTunnelPayload(req.console) || (resp.Registration.AdmissionRevision != 0) != req.console) {
		return staffTunnelResponse{}, false
	}
	if resp.Bootstrap != nil && resp.Bootstrap.Payload != staffTunnelPayload(req.console) {
		return staffTunnelResponse{}, false
	}
	switch {
	case req.op == "poll" && req.console:
		return taken, taken.Payload == staffTunnelConsolePayload && taken.ConsoleState == "" &&
			taken.AdmissionRevision == req.admissionRevision && taken.ReportSeq == req.reportSeq
	case req.op == "status" && !none:
		ready := staffTunnelConsoleAdmits(taken.ConsoleState)
		return taken, taken.Payload == staffTunnelConsolePayload && taken.ReportSeq == 0 && validStaffTunnelConsoleState(taken.ConsoleState) &&
			(resp.State == "waiting" || resp.State == "ready") && ready == (resp.State == "ready") && (!ready || taken.AdmissionRevision != 0)
	default:
		return taken, none
	}
}

func (r staffTunnelResponse) withConsoleFields(taken staffTunnelResponse) staffTunnelResponse {
	if r.State == staffTunnelUnavailableState {
		return r
	}
	r.Payload, r.ConsoleState, r.AdmissionRevision, r.ReportSeq = taken.Payload, taken.ConsoleState, taken.AdmissionRevision, taken.ReportSeq
	return r
}
