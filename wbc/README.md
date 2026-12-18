# wbc — 바이너리 암호화 PoC (LLVM Pass + 로드타임 복호화)

Linux x86_64 ELF의 **선택 함수를 암호화**해 디스크상에서 숨기고, **실행 시점에만** 메모리에서
복호화한다. 타깃(`../tests/Dhrystone/`)의 **소스와 CMakeLists는 무수정**이다.

## 4단계 파이프라인

1. **LLVM Pass** (`pass/WbcPass.cpp`) — New-PM 플러그인. `WBC_CONFIG`(env)가 가리키는
   `wbc.yaml`의 함수만 `setSection("__wbc_enc")`로 표시. ctor는 주입하지 않음.
2. **링크** — 런타임 오브젝트(`runtime/wbc_rt.c`)가 최종 실행파일에 포함. 런타임은
   단일 `constructor(101)` ctor와 `.wbc_key`(32B) 섹션, `wbc_decrypt_region`을 제공.
3. **Post-link** (`postlink/wbc_postlink.py`, LIEF) — `__wbc_enc`를 난수 key/iv로
   **AES-128-CTR 암호화**하고 `.wbc_key`에 key(16)+iv(16)를 주입.
4. **로드타임 복호화** — ctor가 경계심볼 `__start/__stop___wbc_enc`를 읽어
   `mprotect`(RWX-transient) → EVP AES-CTR 복호화 → `mprotect(R-X)`.

## 사용법

```bash
# 사전: Pass 빌드
cmake -S wbc/pass -B wbc/pass/build -DLLVM_DIR=/usr/lib/llvm-13/lib/cmake/llvm
cmake --build wbc/pass/build
# Python 도구 (venv)
wbc/.venv/bin/pip install pyyaml lief cryptography pytest

# 빌드 + 보호 + 검증
bash wbc/scripts/build_and_protect.sh     # OPT/CIPHER env로 조정 (기본 -O2, aes)
bash wbc/tests/golden_test.sh             # 원본 vs 보호본 결정적 출력·exit 일치
bash wbc/scripts/verify.sh                # 바이트복원·relocation·심볼배치·페이지공유

# 단위 테스트
wbc/.venv/bin/python -m pytest wbc/tests/ -q   # Python: config, cipher (AES KAT)
bash wbc/tests/run_c_tests.sh                  # C: pyca↔EVP cross-KAT, region involution
bash wbc/tests/pass_smoke.sh                   # LLVM pass: marking, block+flow config, no-ctor
```

보호 대상은 `config/wbc.yaml`의 `targets.functions`로 지정한다.

## 인터페이스 계약

| 항목 | 값 |
|---|---|
| 보호 섹션 | `__wbc_enc` (C-식별자 → 링커가 `__start/__stop___wbc_enc` 생성, 참조 시) |
| 키 섹션 / 심볼 | 섹션 `.wbc_key`, 심볼 `__wbc_key[32]` = key[0:16] + iv[16:32] |
| config 전달 | **env `WBC_CONFIG`** (Pass가 `getenv`). `-mllvm`은 `-fpass-plugin`에서 실패 |
| 복호화 API | `void wbc_decrypt_region(unsigned char *base, size_t len, const unsigned char key[16], const unsigned char iv[16])` (AES-128-CTR) |
| ctor | 런타임 `__attribute__((constructor(101)))` **1회 등록** (Pass 미주입) |
| 경계 미존재 | 런타임 weak 참조 + `start==stop` 스킵 (CMake probe 통과) |

## PoC 기준 충족 (검증 방식)

- **① 정적분석 방어** — `__wbc_enc`가 디스크상 AES 암호문(verify: 평문과 상이, 엔트로피 상승).
  보호 함수는 평문 바이너리에서 사라짐. 수용기준은 **바이트 복원 일치**(디스어셈블 diff 아님).
- **② 키추출 방어(메커니즘)** — 실제 AES-128-CTR, 빌드마다 난수 키, 로드타임 복호화.
  pyca↔C **교차 KAT**로 상호운용 증명. *키 내장은 명시적 한계(아래).*
- **③ 타깃 실행** — Dhrystone golden(시간무관 최종변수 블록 + exit code) 완전 일치.
- **④ 소스 무수정 + LLVM 마킹** — Dhrystone 소스/CMakeLists 불변, 함수 선택은 Pass가 수행.

## 한계 / 제품화 이월 (스펙 §9)

- **키 내장**: PoC는 `.wbc_key`에 평문 키를 둔다 → 진짜 ②는 **WBC(Chow WB-AES + 외부인코딩 +
  키흡수)**로 교체해야 한다. 현재는 메커니즘 검증용.
- **인라인 한계(H1)**: `-O2`에서 호출부 인라인된 함수(예 `Proc_1..5`)는 평문 사본이 남는다.
  Goal ①은 **아웃오브라인 심볼 보호**로 정의. `verify.sh`가 각 대상의 `__wbc_enc` 소속을 리포트.
- **페이지 공유**: Dhrystone의 `__wbc_enc`는 `.text`와 페이지를 공유 → ctor가 **RWX-transient**로
  처리(쓰기 동안 EXEC 유지). 제품은 `__wbc_enc`를 **페이지 격리**해 W^X를 유지하는 편이 안전.
- **하드닝 타깃의 `mprotect(+X)`**: SELinux execmem/MDWE/exec-shield 환경에서는 로드타임
  W→X가 거부될 수 있다 → 실배포 타깃에서 **재검증 필요**(존재 리스크).
- **멀티아키**: x86_64가 주 타깃. **AArch64(ARMv8)는 검증 완료** — Raspberry Pi 4
  (Cortex-A72, Debian 13, clang/LLVM 19)에서 전체 파이프라인·golden·verify·단위테스트
  통과. 단 ARM은 I-캐시가 비일관적이라 복호화 후 **I-캐시 무효화가 필수**다(런타임이
  `__builtin___clear_cache`로 처리; x86에서는 no-op). 반증 실험: 플러시 제거 시 40회 중
  38회 SIGILL/SIGSEGV(stale 암호문 인출). ARM32/Thumb, PAC/BTI 하드닝은 미검증(이월).
- **postlink 언어**: PoC는 Python+LIEF → 제품은 C++ LIEF/libObject.
- **방어 모듈**: 안티디버그/무결성/환경검증은 `wbc_defense_gate()` no-op 자리만 둠.
- **보호 입도**: `__wbc_enc` 단일 CTR 영역 → 제품은 per-function `__wbc_meta` 세분화 가능.
