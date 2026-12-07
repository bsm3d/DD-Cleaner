// DD Cleaner
// © Benoit Saint-Moulin - 2026
// Version du fichier : 1.0.0
// Fonction du fichier : About page: version, author and project page, with the check of the latest release on GitHub.

#include "pages.hpp"

#include <ddcore/update.hpp>

using namespace dd;

namespace {

HWND result_label = nullptr;

void check_update() {
    bool started = ui::run_async(L"Checking for updates on GitHub...", [](const Stop&, const Progress&) {
        ReleaseInfo r = latest_release();
        return [r] {
            if (!r.ok) {
                SetWindowTextW(result_label, L"The check failed.");
                ui::set_status(L"Update check failed.");
                ui::warn(r.error);
                return;
            }
            std::wstring when = r.date.empty() ? L"" : L" (" + r.date + L")";
            if (compare_versions(r.version, app_version) <= 0) {
                std::wstring text = L"DD Cleaner " + std::wstring(app_version) + L" is up to date. Latest release: " + r.tag + when + L".";
                SetWindowTextW(result_label, text.c_str());
                ui::set_status(L"No update available.");
                return;
            }
            std::wstring text = L"Version " + r.version + when + L" is available. You have " + app_version + L".";
            SetWindowTextW(result_label, text.c_str());
            ui::set_status(L"Update available: " + r.version + L".");
            if (ui::confirm(text + L"\n\nOpen the release page to download it?", L"Update available")) ui::open_url(r.url);
        };
    });
    // the result runs on the UI thread after this returns, so the label cannot overwrite it
    if (started) SetWindowTextW(result_label, L"Checking...");
}

}  // namespace

void build_about_pages() {
    ui::Page& p = ui::add_page(L"About", L"About");
    p.button(L"Check for updates", check_update, 160);
    p.button(L"Open the GitHub page", [] { ui::open_url(repo_url); }, 170, false);
    result_label = p.label(L"", ui::FILL);
    HWND body = p.text(1);
    ui::set_text(body, L"DD Cleaner " + std::wstring(app_version) + L"\n"
                       L"© Benoit Saint-Moulin - 2026\n\n"
                       L"Project page and releases: " + repo_url + L"\n");
    p.set_summary(L"Checking for updates reads the latest release from api.github.com. Nothing else is sent.");
}
