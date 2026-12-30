// libFuzzer target for the pure string/path helpers used by the driver.
// Every property is named: a violation aborts with "PROPERTY <name>", which becomes the finding signature.
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <string>
#include <vector>
#include "cangjie/Driver/ResponseFilePolicy.h"
#include "cangjie/Utils/FileUtil.h"

using namespace Cangjie;
using Strs = std::vector<std::string>;
#define PROP(name, cond) do { if (!(cond)) { fprintf(stderr, "PROPERTY %s\n", name); abort(); } } while (0)

// Reference tokenizer: the documented CommandLineToArgvW / CRT rules.
static Strs ParseCrt(const std::string& s)
{
    Strs out; size_t i = 0;
    while (i < s.size()) {
        while (i < s.size() && (s[i] == ' ' || s[i] == '\n')) i++;
        if (i >= s.size()) break;
        std::string cur; bool q = false;
        while (i < s.size() && (q || (s[i] != ' ' && s[i] != '\n'))) {
            size_t bs = 0;
            while (i < s.size() && s[i] == '\\') { bs++; i++; }
            if (i < s.size() && s[i] == '"') {
                cur.append(bs / 2, '\\');
                if (bs % 2) cur += '"'; else q = !q;
                i++;
            } else {
                cur.append(bs, '\\');
                if (i < s.size() && (q || (s[i] != ' ' && s[i] != '\n'))) cur += s[i++];
            }
        }
        out.push_back(cur);
    }
    return out;
}

static std::string Resolve(const std::string& p)
{
    Strs st;
    for (auto& c : FileUtil::SplitStr(p, '/')) {
        if (c == ".") continue;
        if (c == "..") { if (!st.empty()) st.pop_back(); continue; }
        st.push_back(c);
    }
    std::string r;
    for (auto& c : st) r += "/" + c;
    return r;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    // Input = NUL-separated strings, like argv.
    Strs in(1);
    for (size_t i = 0; i < size; i++) { if (data[i]) in.back() += static_cast<char>(data[i]); else in.emplace_back(); }
    if (in.size() < 2) in.emplace_back();
    const std::string &a = in[0], &b = in[1];

    auto n = FileUtil::Normalize(a);
    PROP("normalize-idempotent", FileUtil::Normalize(n) == n);
    PROP("normalize-no-double-slash", n.find("//") == std::string::npos);
    PROP("filename-no-slash", FileUtil::GetFileName(a).find('/') == std::string::npos);
    PROP("joinpath-suffix", FileUtil::JoinPath(a, "x").back() == 'x');
    PROP("pkgname-no-slash", FileUtil::GetPkgNameFromRelativePath(a).find('/') == std::string::npos);
    (void)FileUtil::GetFileBase(a);
    (void)FileUtil::GetFileExtension(a);
    (void)FileUtil::GetFileNameWithoutExtension(a);
    (void)FileUtil::GetDirPath(a);
    (void)FileUtil::HasCJDExtension(a);
    (void)FileUtil::IsIdentifier(a, false);
    (void)FileUtil::TransferEscapeBacktick(a);
    (void)FileUtil::CheckCommandLineInjection(a);
    if (!a.empty()) (void)FileUtil::ConvertFilenameToLtoLibCangjieFormat(a); // callers never pass an empty name
    (void)FileUtil::RemovePathPrefix(a, {b});
    PROP("cjo-name-roundtrip", a.find("::") == std::string::npos || a.find('@') != std::string::npos ||
        a.find("::") != a.rfind("::") || a.find(":::") != std::string::npos ||
        FileUtil::ToPackageName(FileUtil::ToCjoFileName(a)) == a);
    for (auto& s : FileUtil::SplitStr(a, '/')) PROP("splitstr-piece", !s.empty() && s.find('/') == std::string::npos);

    // Contract from FileUtil.h: both absolute, a base folder ends with '/'.
    auto base = Resolve("/" + a) + "/";
    auto path = Resolve("/" + b);
    (void)FileUtil::GetRelativePath(a, b);
    if (!path.empty()) {
        auto rel = FileUtil::GetRelativePath(base, path);
        PROP("relative-path-resolves", rel && Resolve(base + *rel) == path);
    }

    Strs args{"tool"};
    args.insert(args.end(), in.begin(), in.end());
    PROP("windows-cmdline-roundtrip", ParseCrt(BuildWindowsCommandLine(args)) == args);
    PROP("windows-rsp-roundtrip", ParseCrt(WindowsStyleRspSerialize(args)) == in);
    return 0;
}
