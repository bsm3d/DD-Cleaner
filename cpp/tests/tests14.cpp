// DD Cleaner
// © Benoit Saint-Moulin - 2026
// Version du fichier : 1.0.0
// Fonction du fichier : Tests the update check: version comparison and the reading of a GitHub release answer.

#include <cstdio>

#include <ddcore/update.hpp>

using namespace dd;

static int failures = 0, checks = 0;

#define CHECK(cond)                                                                \
    do {                                                                           \
        ++checks;                                                                  \
        if (!(cond)) {                                                             \
            ++failures;                                                            \
            std::fprintf(stderr, "FAILED %s:%d  %s\n", __FILE__, __LINE__, #cond); \
        }                                                                          \
    } while (0)

namespace {

void test_compare() {
    CHECK(compare_versions(L"1.0.0", L"1.0.0") == 0);
    CHECK(compare_versions(L"v1.0.0", L"1.0.0") == 0);
    CHECK(compare_versions(L"1.0", L"1.0.0") == 0);
    CHECK(compare_versions(L"1.0.0", L"1.0.1") < 0);
    CHECK(compare_versions(L"1.10.0", L"1.9.9") > 0);
    CHECK(compare_versions(L"V2.0.0", L"1.99.99") > 0);
    CHECK(compare_versions(L"1.2.0-beta", L"1.2.0") == 0);
    CHECK(compare_versions(L"", L"0.0.1") < 0);
}

void test_parse() {
    auto r = parse_release(R"({"tag_name":"v1.2.3","html_url":"https://github.com/bsm3d/DD-Cleaner/releases/tag/v1.2.3",)"
                           R"("published_at":"2026-12-06T10:00:00Z","assets":[]})");
    CHECK(r.ok);
    CHECK(r.tag == L"v1.2.3");
    CHECK(r.version == L"1.2.3");
    CHECK(r.date == L"2026-12-06");
    CHECK(r.url == L"https://github.com/bsm3d/DD-Cleaner/releases/tag/v1.2.3");

    auto odd = parse_release(R"({"tag_name":"1.3.0","html_url":"https://evil.example/download"})");
    CHECK(odd.ok);
    CHECK(odd.version == L"1.3.0");
    CHECK(odd.url == std::wstring(repo_url) + L"/releases");
    CHECK(odd.date.empty());

    CHECK(!parse_release("not json").ok);
    CHECK(!parse_release(R"({"message":"Not Found"})").ok);
    CHECK(!parse_release(R"({"tag_name":"latest"})").ok);
    CHECK(!parse_release("[]").ok);
}

}  // namespace

int run_update_tests() {
    int start_checks = checks, start_failures = failures;
    test_compare();
    test_parse();
    std::printf("update: %d checks, %d failed\n", checks - start_checks, failures - start_failures);
    return failures;
}
