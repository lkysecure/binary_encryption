# 바이너리 암호화 (WBC) — PoC

Linux x86-64 ELF의 **선택된 함수를 디스크상에서 AES-128-CTR로 암호화**하여 정적 분석으로부터
숨기고, **로드 시점에만** 메모리에서 복호화하는 기법의 개념 증명(PoC)이다. 보호 대상 프로그램의
**소스와 CMakeLists는 전혀 수정하지 않는다** — 함수 선택은 YAML 설정으로 구동되는 LLVM Pass가,
암호화는 링크 후(post-link) 단계가 담당한다.

- AArch64/ARMv8 검증 완료(Raspberry Pi 4, LLVM 19).
- 설계 근거·제품화 이월 항목: [`wbc/README.md`](wbc/README.md), [`바이너리_암호화_기술_설계안.md`](바이너리_암호화_기술_설계안.md)
- 아키텍처를 고친 Phase-0 스파이크 결과: `wbc/spike/FINDINGS.md`
- 문서·커밋 작업 언어는 한국어.

## 4단계 파이프라인

| 단계 | 구성요소 | 역할 |
|---|---|---|
| ① LLVM Pass | `wbc/pass/WbcPass.cpp` | `WBC_CONFIG`(env)의 YAML에 명시된 함수만 `__wbc_enc` 섹션으로 마킹. ctor는 주입하지 않음 |
| ② 링크 | `wbc/runtime/wbc_rt.c` | 단일 `constructor(101)`, `.wbc_key`(32B) 섹션, `wbc_decrypt_region`(EVP AES-128-CTR) 제공. `-lcrypto` 필요 |
| ③ Post-link | `wbc/postlink/wbc_postlink.py` | LIEF + cryptography로 `__wbc_enc`를 난수 key/iv로 암호화, `.wbc_key`에 key(16)+iv(16) 기록 |
| ④ 로드타임 복호화 | 런타임 ctor | 경계심볼 `__start/__stop___wbc_enc` 읽어 `mprotect`로 쓰기 허용 → in-place AES-CTR 복호화 → `R-X` 복원 |

> **두 가지 설계 제약**: config는 반드시 env `WBC_CONFIG`로 전달(`-mllvm`은 `-fpass-plugin`에서
> 실패). 그리고 `__wbc_enc`가 live `.text`와 페이지를 공유하면 쓰기 위해 EXEC을 내릴 때 실행 중
> 코드가 de-exec되어 segfault → 이를 피하는 3가지 격리 모드(`none`/`hybrid`/`section`)가 있다.
> 자세한 내용은 [`CLAUDE.md`](CLAUDE.md), [`wbc/README.md`](wbc/README.md) 참조.

## 저장소 구성

```
wbc/                 WBC 파이프라인 (pass / runtime / postlink / scripts / corpus_validate / tests)
tests/Dhrystone/     1차 타깃 (저장소에 직접 포함)
tests/<OSS>/         코퍼스 검증용 OSS 9종 — git 서브모듈 (아래 참조)
CLAUDE.md            아키텍처·제약 요약
바이너리_암호화_기술_설계안.md   설계안 (한국어)
```

## 서브모듈 (코퍼스 검증 대상 OSS 9종)

파이프라인을 9종 OSS 프로그램으로 일반화해 검증한다. 이 소스들은 **업스트림 무수정** 상태로
사용하므로 저장소에 벤더링하지 않고 **git 서브모듈로 특정 커밋에 고정**한다(설정 YAML의 함수명이
해당 버전에 맞춰져 있어 버전 고정이 필수). WBC 연동물(설정·스크립트)만 `wbc/corpus_validate/`에
직접 포함된다.

| 서브모듈 | 경로 | 업스트림 |
|---|---|---|
| cJSON | `tests/cJSON` | https://github.com/DaveGamble/cJSON |
| jq | `tests/jq` | https://github.com/jqlang/jq |
| lua | `tests/lua` | https://github.com/lua/lua |
| lz4 | `tests/lz4` | https://github.com/lz4/lz4 |
| mimalloc | `tests/mimalloc` | https://github.com/microsoft/mimalloc |
| sqlite | `tests/sqlite` | https://github.com/sqlite/sqlite |
| tinycc | `tests/tinycc` | https://github.com/TinyCC/tinycc |
| toybox | `tests/toybox` | https://github.com/landley/toybox |
| zlib | `tests/zlib` | https://github.com/madler/zlib |

### clone 및 서브모듈 가져오기

```bash
# 신규 clone 시 서브모듈까지 한 번에
git clone --recurse-submodules <this-repo-url>

# 이미 clone 한 경우 — 고정된 커밋으로 초기화/체크아웃
git submodule update --init --recursive

# 업스트림 최신으로 갱신하려면(핀 커밋이 바뀌므로 신중히)
git submodule update --remote tests/<name>
```

> 서브모듈을 가져오지 않으면 `tests/<OSS>/` 디렉터리가 비어 있어 코퍼스 run 스크립트가 실패한다.
> Dhrystone만 검증한다면 서브모듈 없이도 동작한다.

## 빌드 & 테스트

### 사전 준비

```bash
# LLVM Pass 빌드 (LLVM 13 — API 버전 민감. --update-section은 GNU objcopy 필요)
cmake -S wbc/pass -B wbc/pass/build -DLLVM_DIR=/usr/lib/llvm-13/lib/cmake/llvm
cmake --build wbc/pass/build

# Python 도구 venv (자동 생성 안 됨)
python3 -m venv wbc/.venv
wbc/.venv/bin/pip install pyyaml lief cryptography pytest
```

### Dhrystone (1차 타깃)

```bash
bash wbc/scripts/build_and_protect.sh   # env: OPT(기본 O2), CIPHER(기본 aes)
bash wbc/tests/golden_test.sh           # 원본 vs 보호본: 출력·exit 완전 일치
bash wbc/scripts/verify.sh              # 바이트 복원·relocation·심볼 배치·페이지 공유
```

### 코퍼스 (서브모듈 OSS — 소스/CMakeLists 무수정)

```bash
# 타깃별 스크립트 1개씩. ISO 모드: none | hybrid | section
ISO=hybrid bash wbc/corpus_validate/run_zlib.sh
ISO=section bash wbc/corpus_validate/run_sqlite.sh
# run_cJSON.sh, run_jq.sh, run_lua.sh, run_lz4.sh, run_mimalloc.sh,
# run_tinycc.sh, run_toybox.sh 동일 패턴
```

### 단위 테스트

```bash
wbc/.venv/bin/python -m pytest wbc/tests/ -q   # config + cipher (AES KAT)
bash wbc/tests/run_c_tests.sh                  # pyca↔EVP cross-KAT, region involution
bash wbc/tests/pass_smoke.sh                   # Pass가 함수 마킹·ctor 미주입 확인
```

## 수용 기준: 바이트 복원 (디스어셈블 아님)

보호의 정확성은 `decrypt(ciphertext, key/iv) == 암호화 전 평문 마킹 바이트`로 증명한다
(디스어셈블 diff가 아님). `wbc/corpus_validate/verify_generic.sh`(코퍼스)와
`wbc/scripts/verify.sh`(Dhrystone)가 이를 구현한다.

## 알려진 한계 (PoC 범위 — 수정 전 `wbc/README.md` §한계 확인)

- **키 평문 내장**: `.wbc_key`에 평문 저장. 메커니즘 검증용이며, 실제 목표는 화이트박스 AES
  (Chow WB-AES + 외부 인코딩). 버그 아님.
- **인라이닝(`-O2`)**: 호출부에 인라인된 함수는 평문 사본이 남아 아웃오브라인 심볼만 보호 가능.
  Dhrystone 설정이 `Proc_1..5`를 제외하는 이유.
- **아키텍처**: x86-64 1차 타깃, AArch64/ARMv8 검증 완료(ARM은 비일관 I-cache라 복호화 후
  `__builtin___clear_cache` 필수). ARM32/Thumb·PAC/BTI는 미검증.
- **`mprotect(+X)`**: SELinux execmem / MDWE 환경에서 거부될 수 있어 실제 배포 대상은 재검증 필요.
