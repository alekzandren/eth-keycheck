#include "keycheck/util.hpp"

#include <cctype>

namespace keycheck {

    std::string to_lower(std::string_view text) {
        std::string out;
        out.reserve(text.size());
        for (const char c : text) {
            out.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
        }
        return out;
    }

    std::string trim(std::string_view text) {
        std::size_t begin = 0;
        std::size_t end = text.size();
        while (begin < end && std::isspace(static_cast<unsigned char>(text[begin])) != 0) {
            ++begin;
        }
        while (end > begin && std::isspace(static_cast<unsigned char>(text[end - 1])) != 0) {
            --end;
        }
        return std::string(text.substr(begin, end - begin));
    }

    std::string collapse_spaces(std::string_view text) {
        std::string out;
        out.reserve(text.size());
        bool pending_space = false;
        for (const char c : text) {
            if (std::isspace(static_cast<unsigned char>(c)) != 0) {
                pending_space = !out.empty();
                continue;
            }
            if (pending_space) {
                out.push_back(' ');
                pending_space = false;
            }
            out.push_back(c);
        }
        return out;
    }

    std::vector<std::string> split_words(std::string_view text) {
        std::vector<std::string> words;
        std::size_t pos = 0;
        while (pos < text.size()) {
            while (pos < text.size() && std::isspace(static_cast<unsigned char>(text[pos])) != 0) {
                ++pos;
            }
            const std::size_t start = pos;
            while (pos < text.size() && std::isspace(static_cast<unsigned char>(text[pos])) == 0) {
                ++pos;
            }
            if (pos > start) {
                words.emplace_back(text.substr(start, pos - start));
            }
        }
        return words;
    }

} // namespace keycheck