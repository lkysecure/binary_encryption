#include "llvm/Passes/PassPlugin.h"
#include "llvm/Passes/PassBuilder.h"
#include "llvm/IR/Module.h"
#include "llvm/Support/raw_ostream.h"
#include <cstdlib>
using namespace llvm;
namespace {
struct TrivialPass : PassInfoMixin<TrivialPass> {
  PreservedAnalyses run(Module &M, ModuleAnalysisManager &) {
    const char *cfg = getenv("WBC_CONFIG");
    errs() << "[TrivialPass] fired; WBC_CONFIG=" << (cfg ? cfg : "<unset>") << "\n";
    for (Function &F : M)
      if (!F.isDeclaration()) F.setSection("__wbc_enc");
    return PreservedAnalyses::none();
  }
};
}
extern "C" LLVM_ATTRIBUTE_WEAK PassPluginLibraryInfo llvmGetPassPluginInfo() {
  return {LLVM_PLUGIN_API_VERSION, "TrivialPass", LLVM_VERSION_STRING,
    [](PassBuilder &PB){
      PB.registerOptimizerLastEPCallback(
        [](ModulePassManager &MPM, PassBuilder::OptimizationLevel){ MPM.addPass(TrivialPass()); });
    }};
}
