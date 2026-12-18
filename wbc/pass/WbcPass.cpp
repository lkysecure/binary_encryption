// WbcPass: New-PM plugin. Marks ONLY the functions named in WBC_CONFIG into
// section __wbc_enc. Injects NO constructor (the runtime owns the single ctor).
#include "llvm/Passes/PassPlugin.h"
#include "llvm/Passes/PassBuilder.h"
#if LLVM_VERSION_MAJOR >= 14
#include "llvm/Passes/OptimizationLevel.h"  // OptimizationLevel moved out of PassBuilder
#endif
#include "llvm/IR/Module.h"
#include "llvm/Support/Alignment.h"
#include "llvm/Support/raw_ostream.h"
#include <cstdlib>
#include <fstream>
#include <set>
#include <string>

// Page-align each marked function so the OUTPUT __wbc_enc section starts on a
// page boundary (its sh_addralign becomes the max symbol alignment). This gives
// START isolation at compile time with no linker script: __wbc_enc no longer
// shares a page with the tail of .text, so the load-time ctor's own code is never
// on the pages it rewrites -> the RWX-transient hack is not needed for safety.
// END isolation (padding so the *next* section starts on a fresh page) still
// needs a one-line link-time rule, because a per-TU pass cannot know the final
// aggregate section size or what the linker places next (see wbc_isolate_end.ld).
// 0x1000 = x86-64 common page (PoC is x86_64-only); a product should derive this
// from the target page size.
#ifndef WBC_PAGE_ALIGN
#define WBC_PAGE_ALIGN 4096
#endif

using namespace llvm;

namespace {

// Minimal parser for the PoC config: collect the items of the `functions:`
// YAML list (`- name` entries). Good enough for wbc.yaml; not a full YAML parser.
static std::set<std::string> loadTargets(const char *path) {
  std::set<std::string> out;
  if (!path) return out;
  std::ifstream in(path);
  if (!in) return out;
  std::string line;
  bool inFns = false;
  auto lstrip = [](const std::string &s) {
    size_t i = s.find_first_not_of(" \t");
    return i == std::string::npos ? std::string() : s.substr(i);
  };
  size_t fnsIndent = std::string::npos;
  while (std::getline(in, line)) {
    // strip trailing CR / comments
    size_t h = line.find('#');
    if (h != std::string::npos) line = line.substr(0, h);
    while (!line.empty() && (line.back() == '\r' || line.back() == ' ' || line.back() == '\t'))
      line.pop_back();
    if (line.empty()) continue;
    size_t indent = line.find_first_not_of(" \t");
    std::string body = lstrip(line);
    if (!inFns) {
      if (body.rfind("functions:", 0) == 0) {
        std::string rest = lstrip(body.substr(std::string("functions:").size()));
        if (!rest.empty() && rest[0] == '[') {
          // flow style: functions: [a, b, c]  (parity with config.py)
          size_t close = rest.find(']');
          std::string items = rest.substr(1, close == std::string::npos
                                                 ? std::string::npos : close - 1);
          size_t pos = 0;
          while (pos <= items.size()) {
            size_t comma = items.find(',', pos);
            std::string tok = items.substr(pos, comma == std::string::npos
                                                   ? std::string::npos : comma - pos);
            // trim whitespace
            size_t a = tok.find_first_not_of(" \t");
            size_t b = tok.find_last_not_of(" \t");
            if (a != std::string::npos) out.insert(tok.substr(a, b - a + 1));
            if (comma == std::string::npos) break;
            pos = comma + 1;
          }
          // single-line flow list fully consumed; stay out of block mode
        } else {
          inFns = true; fnsIndent = indent;  // block style
        }
      }
      continue;
    }
    // inside functions: list items are "- name" at deeper indent
    if (body[0] == '-') {
      std::string name = lstrip(body.substr(1));
      if (!name.empty()) out.insert(name);
    } else if (indent <= fnsIndent) {
      inFns = false;  // dedented to a sibling/parent key
    }
  }
  return out;
}

struct WbcPass : PassInfoMixin<WbcPass> {
  PreservedAnalyses run(Module &M, ModuleAnalysisManager &) {
    std::set<std::string> targets = loadTargets(getenv("WBC_CONFIG"));
    if (targets.empty()) return PreservedAnalyses::all();
    const bool alignFuncs = getenv("WBC_ALIGN_FUNCS") != nullptr;
    unsigned marked = 0;
    for (Function &F : M) {
      if (F.isDeclaration()) continue;
      if (targets.count(F.getName().str())) {
        F.setSection("__wbc_enc");
        // Optional START isolation at compile time (WBC_ALIGN_FUNCS=1): page-align
        // each marked function so the output __wbc_enc section (sh_addralign = max
        // symbol alignment) is page-aligned at its start, with no linker script.
        // Trade-off: up to one page of padding BETWEEN marked functions (waste
        // grows with function count). The product default leaves this OFF and
        // page-aligns only the SECTION linker-side (wbc_isolate.ld), keeping
        // functions packed so total waste is <=2 pages regardless of count.
        // getAlign() (MaybeAlign) is portable across LLVM 13..19; the old
        // getAlignment()->unsigned accessor was removed after LLVM 15.
        if (alignFuncs) {
          MaybeAlign cur = F.getAlign();
          if (!cur || cur->value() < WBC_PAGE_ALIGN)
            F.setAlignment(Align(WBC_PAGE_ALIGN));
        }
        ++marked;
      }
    }
    if (marked)
      errs() << "[WbcPass] marked " << marked << " function(s) into __wbc_enc\n";
    return marked ? PreservedAnalyses::none() : PreservedAnalyses::all();
  }
};

} // namespace

extern "C" LLVM_ATTRIBUTE_WEAK PassPluginLibraryInfo llvmGetPassPluginInfo() {
  return {LLVM_PLUGIN_API_VERSION, "WbcPass", LLVM_VERSION_STRING,
    [](PassBuilder &PB) {
      PB.registerOptimizerLastEPCallback(
#if LLVM_VERSION_MAJOR >= 14
        [](ModulePassManager &MPM, OptimizationLevel) {
#else
        [](ModulePassManager &MPM, PassBuilder::OptimizationLevel) {
#endif
          MPM.addPass(WbcPass());
        });
    }};
}
