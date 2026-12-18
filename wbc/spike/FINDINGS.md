# Phase 0 스파이크 결과 (2026-12-16)

**판정: GO.** 4단계 파이프라인의 존재 리스크·불확실성이 모두 해소됐다.

## 검증 결과

| # | 항목 | 결과 | 영향 |
|---|---|---|---|
| 1 | 존재 리스크: 매핑된 코드 페이지에 쓰고 실행 | **가능** (이 환경, no SELinux/MDWE). 암호화된 `__wbc_enc`를 런타임 복호화 후 `secret_fn(6)=43` exit 0 | 아키텍처 성립 |
| 2 | **페이지 격리 (CRITICAL)** | `__wbc_enc`가 `.text`와 **같은 페이지**면 `mprotect(RW)`(no X)가 **실행 중인 .text를 deexec → segfault** | 아래 결정 참조 |
| 3 | Pass EP 발화 -O 레벨 | **-O0/-O1/-O2 전부 발화** (`__wbc_enc` 생성) | -O 자유; 현실성 위해 -O2 |
| 4 | config 전달 (B2) | **`-mllvm -wbc-config` 실패**(cl::opt 미등록 타이밍). **env var `WBC_CONFIG` 성공** | 전달 = env var |
| 5 | ctor 단일등록 (B1) | 2개 마킹 TU + 런타임 `constructor(101)` → **ctor 1회**. Pass는 append 안 함 | B1 fix 유효 |
| 6 | 섹션 바이트 갱신 도구 | `llvm-objcopy`에 **`--update-section` 없음**(LLVM 13). GNU `objcopy`(2.34) 지원 | postlink는 LIEF(계획대로) 또는 GNU objcopy |
| 7 | LLVM 13 API | 콜백은 **`PassBuilder::OptimizationLevel`**(중첩). 설계안 골격의 top-level `OptimizationLevel`은 LLVM 14+ | Task 3 수정 |
| 8 | 경계심볼 | `__start/__stop___wbc_enc`는 **참조될 때만** 링커가 생성(런타임이 weak extern 참조 → OK) | 설계대로 |

## 결정 (계획 반영)

- **config 전달**: `-mllvm` 대신 **env var `WBC_CONFIG`**를 Pass가 `getenv`로 읽음. (빌드 통합은 `WBC_CONFIG=... cmake/clang`)
- **페이지 격리 (CRITICAL)**: approach (B)의 `mprotect(RW)`(no X)는 `__wbc_enc`가 bootstrap 코드와 페이지를 공유하면 치명적. 두 길 중 택1:
  - (권장) **`__wbc_enc`를 자체 페이지로 격리** — 링커 스크립트/정렬로 `__wbc_enc`를 페이지 경계에 두고, bootstrap `.text`와 분리. 그러면 RW(no X)가 실행 코드를 건드리지 않음 (진정한 W^X 전환).
  - (대안) ctor가 **쓰기 동안 EXEC 유지**(RWX→쓰기→RX). 스파이크는 이 경로로 PASS. 단 W^X 약화.
- 실 구현은 **격리를 우선 시도**하고, 불가 시 RWX-transient로 폴백. verify에서 `__wbc_enc` 페이지 공유 여부 점검.

## 재현
`bash run.sh` 참조. 스파이크 코드는 Phase 1 착수 전 `wbc/spike/` 삭제(커밋 이력만 남김).
