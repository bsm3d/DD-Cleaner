// DD Cleaner
// © Benoit Saint-Moulin - 2026
// Version du fichier : 1.0.0
// Fonction du fichier : Declares the application version and the check of the latest DD Cleaner release published on GitHub.

#pragma once

#include <string>

namespace dd {

constexpr const wchar_t* app_version = L"1.0.0";
constexpr const wchar_t* repo_url = L"https://github.com/bsm3d/DD-Cleaner";
constexpr const wchar_t* latest_release_api = L"https://api.github.com/repos/bsm3d/DD-Cleaner/releases/latest";

struct ReleaseInfo {
    bool ok = false;
    std::wstring tag;         // "v1.0.0"
    std::wstring version;     // "1.0.0"
    std::wstring url;         // release page on github.com
    std::wstring date;        // "2026-12-06"
    std::wstring error;
};

// Negative, zero or positive like strcmp. A leading "v" and any suffix after the digits of a part ("1.2.0-beta") are ignored.
int compare_versions(const std::wstring& a, const std::wstring& b);
// The answer of the GitHub "latest release" API. A page outside github.com is dropped for the repository page.
ReleaseInfo parse_release(const std::string& json_body);
// Network call: one GET to api.github.com, nothing else is sent.
ReleaseInfo latest_release();

}  // namespace dd
