#pragma once

#include <string>
#include <vector>

namespace maddroid::ril {

struct GOTHookEntry {
    const char* symbolName;
    void* replacement;
};

int patchSharedLibraryGOT(const char* libraryNameSubstring, const std::vector<GOTHookEntry>& hooks);

}  // namespace maddroid::ril
