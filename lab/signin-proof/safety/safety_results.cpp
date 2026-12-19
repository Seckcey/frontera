#include "safety_contract.hpp"

#include <fstream>

namespace frontera::safety {

const char* name(CaseId id) {
    switch (id) {
    case CaseId::transition: return "transition";
    case CaseId::identity: return "identity";
    case CaseId::page: return "page";
    case CaseId::display: return "display";
    case CaseId::stop: return "stop";
    case CaseId::expiry: return "expiry";
    default: return "participant_loss";
    }
}

const char* name(RaceBarrier barrier) {
    switch (barrier) {
    case RaceBarrier::queued: return "queued";
    case RaceBarrier::before_validation: return "before_validation";
    case RaceBarrier::after_validation: return "after_validation";
    case RaceBarrier::before_delivery: return "before_delivery";
    case RaceBarrier::after_delivery: return "after_delivery";
    default: return "none";
    }
}

const char* name(Verdict verdict) {
    switch (verdict) {
    case Verdict::pass: return "pass";
    case Verdict::fail: return "fail";
    case Verdict::blocked: return "blocked";
    default: return "inconclusive";
    }
}

bool write_results(const wchar_t* path, const std::vector<CaseResult>& results) {
    std::ofstream file(path, std::ios::binary | std::ios::trunc);
    for (const auto& it : results) // Reasons are fixed phrases without quotes, so nothing needs escaping.
        file << "{\"case\":\"" << name(it.id) << "\",\"barrier\":\"" << name(it.barrier) << "\",\"iteration\":" << it.iteration << ",\"verdict\":\"" << name(it.verdict)
             << "\",\"reason\":\"" << it.reason << "\",\"elapsedUs\":" << it.elapsed_us << ",\"generations\":" << it.generations << ",\"unexpected\":" << it.unexpected_deliveries
             << ",\"stalePaints\":" << it.stale_paints << ",\"staleAnswers\":" << it.stale_answers << ",\"mixedPictures\":" << it.mixed_pictures << ",\"overtakenPaints\":" << it.overtaken_paints << ",\"redirectedReleases\":" << it.redirected_releases << ",\"outstanding\":" << it.outstanding
             << ",\"cleaned\":" << (it.cleaned ? "true" : "false") << "}\n";
    file.close();
    return !file.fail();
}

} // namespace frontera::safety
