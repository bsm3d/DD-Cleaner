// DD Cleaner
// © Benoit Saint-Moulin - 2026
// Version du fichier : 1.0.0
// Fonction du fichier : Implements the version comparison and the read of the latest DD Cleaner release from the GitHub API.

#include <ddcore/update.hpp>

#include <algorithm>
#include <vector>

#include <ddcore/common.hpp>
#include <ddcore/json.hpp>
#include <ddcore/net.hpp>

namespace dd {

namespace {

// Each dotted part keeps only its leading digits, so "1.2.0-beta" reads as 1.2.0
std::vector<long> version_parts(const std::wstring& text) {
    std::wstring s = text;
    if (!s.empty() && (s[0] == L'v' || s[0] == L'V')) s.erase(0, 1);
    std::vector<long> parts;
    std::size_t i = 0;
    while (i < s.size()) {
        long n = 0;
        bool digits = false;
        while (i < s.size() && s[i] >= L'0' && s[i] <= L'9') {
            n = n * 10 + (s[i] - L'0');
            digits = true;
            ++i;
        }
        if (!digits) break;
        parts.push_back(n);
        while (i < s.size() && s[i] != L'.') ++i;
        if (i < s.size()) ++i;
    }
    return parts;
}

}  // namespace

int compare_versions(const std::wstring& a, const std::wstring& b) {
    auto pa = version_parts(a), pb = version_parts(b);
    std::size_t n = std::max(pa.size(), pb.size());
    for (std::size_t i = 0; i < n; ++i) {
        long x = i < pa.size() ? pa[i] : 0, y = i < pb.size() ? pb[i] : 0;
        if (x != y) return x < y ? -1 : 1;
    }
    return 0;
}

// ---------------------------------------------------------------

ReleaseInfo parse_release(const std::string& json_body) {
    ReleaseInfo r;
    Json j;
    if (!try_parse_json(wide(json_body), j) || !j.is_object()) {
        r.error = L"GitHub sent an answer that could not be read.";
        return r;
    }
    r.tag = j.get(L"tag_name").str();
    if (r.tag.empty() || version_parts(r.tag).empty()) {
        r.error = L"The latest release on GitHub has no version number.";
        return r;
    }
    r.version = r.tag[0] == L'v' || r.tag[0] == L'V' ? r.tag.substr(1) : r.tag;
    r.url = j.get(L"html_url").str();
    // the link is opened in the browser: only a github.com page is trusted
    if (!url_host_in(r.url, {L"github.com"})) r.url = std::wstring(repo_url) + L"/releases";
    r.date = j.get(L"published_at").str().substr(0, 10);
    r.ok = true;
    return r;
}

// ---------------------------------------------------------------

ReleaseInfo latest_release() {
    HttpRequest req;
    req.url = latest_release_api;
    req.headers[L"Accept"] = L"application/vnd.github+json";
    req.timeout_ms = 20000;
    req.max_bytes = 2 * 1024 * 1024;
    HttpResponse res = http_request(req);
    ReleaseInfo r;
    if (!res.ok) {
        r.error = L"GitHub could not be reached: " + res.error;
        return r;
    }
    if (res.status == 404) {
        r.error = L"No release is published on GitHub yet.";
        return r;
    }
    if (res.status == 403 || res.status == 429) {
        r.error = L"GitHub refused the request for now (rate limit). Try again later.";
        return r;
    }
    if (res.status != 200) {
        r.error = L"GitHub answered with status " + std::to_wstring(res.status) + L".";
        return r;
    }
    return parse_release(res.body);
}

}  // namespace dd
