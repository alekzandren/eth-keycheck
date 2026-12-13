#pragma once

#include <string>
#include <string_view>
#include <vector>

namespace keycheck {

    struct Extraction {
        std::vector<std::string> keys;
        std::vector<std::string> mnemonics;
    };

    Extraction extract(std::string_view text);

} // namespace keycheck