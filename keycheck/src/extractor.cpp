#include "keycheck/extractor.hpp"

#include "keycheck/util.hpp"

#include <regex>
#include <unordered_set>

namespace keycheck {

    namespace {

        const std::regex& key_pattern() {
            static const std::regex pattern(
                R"(\b(?:private[_\s-]?key|priv[_\s-]?key|secret[_\s-]?key|secret|seed[_\s-]?phrase|mnemonic|pk)\b[ \t]*[=:][ \t]*["'`]?(?:0[xX])?([0-9a-fA-F]{64})["'`]?)",
                std::regex::ECMAScript | std::regex::optimize);
            return pattern;
        }

        const std::regex& mnemonic_pattern() {
            static const std::regex pattern(
                R"(\b(?:mnemonic|seed[_\s-]?phrase|secret[_\s-]?phrase|recovery[_\s-]?phrase)\b[ \t]*[=:][ \t]*["'`]?([a-z]+(?:[ \t]+[a-z]+){11,23})["'`]?)",
                std::regex::ECMAScript | std::regex::optimize);
            return pattern;
        }

    } // namespace

    Extraction extract(std::string_view text) {
        Extraction result;
        const std::string haystack(text);

        std::unordered_set<std::string> seen_mnemonics;
        for (std::sregex_iterator it(haystack.begin(), haystack.end(), mnemonic_pattern()), end;
             it != end; ++it) {
            const std::string candidate = collapse_spaces(to_lower((*it)[1].str()));
            if (!candidate.empty() && seen_mnemonics.insert(candidate).second) {
                result.mnemonics.push_back(candidate);
            }
             }

        std::unordered_set<std::string> seen_keys;
        for (std::sregex_iterator it(haystack.begin(), haystack.end(), key_pattern()), end;
             it != end; ++it) {
            std::string key = to_lower((*it)[1].str());
            if (seen_keys.insert(key).second) {
                result.keys.push_back(std::move(key));
            }
             }

        return result;
    }

} // namespace keycheck