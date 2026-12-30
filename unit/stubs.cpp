// Minimal stand-ins for symbols FileUtil.cpp / ResponseFilePolicy.cpp reference outside their own files.
#include <optional>
#include <string>
#include <string_view>
#include <vector>
#include "cangjie/Basic/Print.h"
#include "cangjie/Basic/Utils.h"
#include "cangjie/Utils/Unicode.h"

namespace Cangjie {
ColorSingleton::ColorSingleton() {}
ColorSingleton::~ColorSingleton() {}
bool IsContextualKeyword(std::string_view) { return false; }
namespace Utils {
std::vector<std::string> SplitString(const std::string& str, const std::string& delimiter)
{
    std::vector<std::string> out;
    size_t start = 0, pos;
    while ((pos = str.find(delimiter, start)) != std::string::npos) {
        out.push_back(str.substr(start, pos - start));
        start = pos + delimiter.size();
    }
    out.push_back(str.substr(start));
    return out;
}
std::vector<std::string> SplitQualifiedName(const std::string& name, bool) { return SplitString(name, "."); }
} // namespace Utils
namespace Unicode {
// ASCII-only decoder: enough for exercising the pointer arithmetic in IsIdentifier.
ConversionResult ConvertUTF8toUTF32(const UTF8** s, const UTF8*, UTF32** t, UTF32*)
{
    if (**s >= 0x80) return ConversionResult::SOURCE_ILLEGAL;
    *(*t)++ = *(*s)++;
    return ConversionResult::OK;
}
bool IsASCIIIdStart(UTF32 c) { return c == '_' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'); }
bool IsASCIIIdContinue(UTF32 c) { return IsASCIIIdStart(c) || (c >= '0' && c <= '9'); }
bool IsCJXIDStart(UTF32) { return false; }
bool IsXIDContinue(UTF32) { return false; }
} // namespace Unicode
} // namespace Cangjie
