# 바이너리 암호화 PoC — 설계 스펙

> 상위 설계안: `바이너리_암호화_기술_설계안.md` (LLVM Pass + WBC 전체 설계)
> 본 문서는 그 설계안을 **PoC 범위로 좁힌** 스펙이며, 구현 계획(`docs/superpowers/plans/2026-12-16-wbc-poc.md`)이 참조한다.

## 1. Intent / Why

설계안의 LLVM Pass + WBC 바이너리 보호 기술을 **실제 배포 제품의 일환**으로 개발하되,
지금은 **PoC**로 핵심 리스크를 먼저 제거한다. 설계안의 4단계 파이프라인
(LLVM Pass → 링크 → postlink → 런타임 ctor) 구조를 그대로 유지하되, 암호 알고리즘만
WBC 대신 **OpenSSL AES-CTR**로 축소하여 엔드투엔드를 먼저 세운다. PoC 코드가 그대로
제품이 되지 않더라도, 되돌리기 힘든 설계 결정(파이프라인 구조·섹션 레이아웃·config 형태·
OpenSSL→WBC 교체 지점)은 지금 올바르게 잡는다.

## 2. Goals / Non-goals / Anti-goals

**Goals (PoC가 증명해야 할 것, 넷 다 필수)**
1. **정적분석 방어** — 보호 함수의 **아웃오브라인 심볼**이 `objdump -d`에서 암호문이 됨. 수용 기준은 "디스어셈블 다름"이 아니라 **key/IV로 복호화한 바이트가 암호화 전 마킹본 섹션과 일치**(거짓양성 방지). 단, `-O2` 인라인으로 호출부에 남는 평문 사본은 PoC 한계(§9).
2. **암호 파이프라인 메커니즘** — 실제 블록암호(AES-128-CTR)로 암호화·복호화가 엔드투엔드로 동작. 키는 임의 생성·바이너리 내장. **주의: 키추출 방어 자체는 증명하지 않음**(키가 평문 상주) — 진짜 방어는 WBC 키흡수 제품단계. PoC는 "WBC drop-in 가능한 cipher 슬롯"을 증명.
3. **타깃 환경 실행** — 보호된 `Dhrystone`가 원본과 동일 실행(고정 입력 + 시간무관 최종값 블록 비교).
4. **소스무수정 LLVM-pass 마킹 실현성** — Dhrystone/CMakeLists 무수정으로 외부 config 지정 함수만 `__wbc_enc`로 마킹됨(제품화 핵심 메커니즘; LLVM 플러그인은 과설계가 아니라 이 목표의 수단).

**Non-goals (제품 단계로 이월)**
- Chow WB-AES / 외부 인코딩 / 키 흡수 (PoC는 AES + 바이너리 내장 키)
- ARM32/ARM64, 멀티 아키텍처 (PoC는 x86_64)
- 방어 모듈(안티디버그/무결성/환경검증) — ctor 체인에 no-op hook 자리만
- 정규식/모듈/데이터 셀렉터, 제외 규칙 (PoC는 함수명 목록만)
- per-function `__wbc_meta` 세분 복호화 (PoC는 `__wbc_enc` 전체 단일 영역)

**Anti-goals (이게 되면 PoC 실패)**
- Dhrystone 소스 또는 CMakeLists 수정 (→ '소스 무수정' 주장 붕괴)
- AES 키를 git에 커밋
- 보호 후 Dhrystone 출력/종료코드가 원본과 달라짐

## 3. Constraints (Global, 모든 작업에 적용)

- 플랫폼: **x86_64 Linux, 동적 PIE ELF**, kernel 5.15, SELinux/MDWE 없음
- 툴체인: **clang/LLVM 13.0.1** (New PM `-fpass-plugin`), **OpenSSL 3.0.10**, cmake 3.29, ld 2.34
- 암호: **AES-128-CTR**, 16바이트 IV를 초기 카운터 블록으로 사용 (라이브러리가 128비트 big-endian 증가)
- postlink 암호화: Python **`cryptography`(pyca, OpenSSL 백엔드)**; 런타임 복호화: C **OpenSSL EVP** (`EVP_aes_128_ctr`)
- **Dhrystone/ 무수정** — 보호는 config + 빌드 플래그 주입 + 빌드후 postlink로만
- AES 키/IV는 빌드마다 난수, `.gitignore`로 커밋 차단

## 4. Approaches (고려 → 선택)

- **(채택) 설계안 4단계 충실 축소** — Pass/runtime/postlink를 실제로 만들되 cipher만 AES로. 제품 구조 그대로 검증, WBC 교체가 drop-in. 작업량 중간.
- (기각) objcopy/소스매크로 단축 — '소스 무수정 + LLVM Pass' 핵심 주장을 증명 못 함.
- (기각) 디스크 암호화만, 런타임 복호화 생략 — 실행 검증(#3)을 못 함.

**런타임 쓰기권한 — (B)안 채택:** `__wbc_enc`를 평범한 R-X로 두고, ctor가
`mprotect(RW)` → 복호화 → `mprotect(R-X)`. (A)안(로드 시 RW + postlink가 세그먼트
`p_flags` 편집)보다 단순하고, "쓴 페이지를 실행"이라는 동일한 존재 리스크를 검증한다.
postlink는 ELF 구조 수술 없이 **바이트 암호화 + 키 주입**만 한다. (A)안은 제품 단계의
W^X 정합성 개선으로 이월.

## 5. 인터페이스 계약 (고정)

- **섹션명 `__wbc_enc`** (C 식별자형) → 링커가 `__start___wbc_enc`/`__stop___wbc_enc` 자동 생성. 보호 영역 = `[__start, __stop)` 단일 CTR 영역. 런타임은 이 경계심볼을 **`weak`로 참조**하고 `start==stop`이면 복호화 skip(B3: CMake probe 링크 보호).
- **`__wbc_key` 섹션, 32바이트**: `[0:16]` = AES-128 key, `[16:32]` = IV(초기 카운터 블록). 런타임이 정의(0으로 초기화), postlink가 덮어씀.
- **ctor `__wbc_ctor`**: **런타임이 `__attribute__((constructor(101)))`로 정의 → TU 수 무관 정확히 1회 등록(B1).** Pass는 ctor를 주입하지 않는다(다중 TU에서 2회 등록 시 AES-CTR 이중복호화로 원복 실패).
- **런타임 복호화 함수**: `void wbc_decrypt_region(unsigned char *base, size_t len, const unsigned char key[16], const unsigned char iv[16]);`. 빌드 전체 **단일 cipher**(스파이크 후 XOR 경로 미보존, H4).
- **config 전달(B2)**: Pass는 `-mllvm -wbc-config=<path>`(`llvm::cl::opt`)로 수신(또는 env `WBC_CONFIG`). `-fplugin-arg-*`는 `-fpass-plugin=`엔 무효라 미사용.
- **postlink CLI**: `wbc_postlink.py --config <yaml> --in <elf> --out <elf> --cipher {xor,aes}`. 지정 심볼이 `__wbc_enc`에 실제 배치됐는지 검증(H3).
- **config(`wbc.yaml`)**: `targets: { functions: [<name>, ...] }` (PoC는 functions만).

## 6. 산출물 레이아웃 (Dhrystone 무수정)

```
binary_encryption/
  Dhrystone/              # 타깃 — 무수정 (git baseline)
  wbc/
    config/wbc.yaml
    pass/      WbcPass.cpp, CMakeLists.txt        # LLVM New PM 플러그인
    runtime/   wbc_rt.c, wbc_rt.h                 # __wbc_ctor, 복호화, mprotect, 방어 hook stub, __wbc_key
    postlink/  wbc_postlink.py, cipher.py, config.py
    scripts/   build_and_protect.sh, verify.sh
    tests/     test_config.py, test_cipher.py, test_runtime_kat.c, golden_test.sh
  docs/superpowers/{specs,plans}/
```

Dhrystone 빌드 통합(무수정): 구성 시
`-DCMAKE_C_FLAGS="-O2 -fpass-plugin=.../libWbcPass.so -fplugin-arg-..."` 주입 +
빌드 후 `wbc_postlink.py` 실행. (`-O2`는 OptimizerLast EP 콜백이 확실히 발화하도록;
Phase 1에서 실제 발화 -O 레벨을 검증해 확정.)

## 7. 개발 순서 (리스크 선제거 → 점진)

- **Phase 0** 존재 리스크 스파이크(throwaway): 손코드로 (B)안 mprotect 복호화 실행 + 자명한 LLVM 플러그인 setSection/경계심볼 확인. go/no-go와 -O 레벨 확정.
- **Phase 1** 엔드투엔드 골격(cipher=XOR): 실제 Pass+runtime+postlink, Dhrystone golden test 통과. #1+#3 증명.
- **Phase 2** OpenSSL AES-CTR 교체: 양측 CTR 의미 일치(교차 KAT), 난수 키 주입. #2 메커니즘 증명.
- **Phase 3** 대상 확장·relocation 검증·verify/README·제품화 갭 문서화.

## 8. Review Focus (스펙이 암시하나 개별 작업 테스트가 놓치기 쉬운 입력/실패)

1. pyca(암호화)와 EVP(복호화)의 CTR 카운터 의미 불일치 → 복호화 후 쓰레기. (교차 KAT로 고정)
2. 선택한 -O 레벨에서 Pass EP 미발화 → 대상이 `__wbc_enc`에 안 들어가 조용히 no-op.
3. `__wbc_enc` 범위 내 로드타임 relocation → ld.so가 복호화된 바이트 훼손.
4. 영역 길이가 16의 배수가 아닐 때(꼬리 바이트) 처리.
5. `mprotect(+X)` 거부(이 환경은 아닐 것이나) → ctor 중단.

## 9. 제품화 이월 항목

OpenSSL AES → Chow WB-AES(외부인코딩·키흡수) / 내장키 → 테이블 흡수 /
x86_64 → ARM32·ARM64(I-캐시 플러시, Thumb/PAC/BTI) / postlink Python → C++ LIEF /
(B)안 → (A)안(로드 RW) 및 하드닝 타깃 `mprotect(+X)` 실환경 검증 /
config 셀렉터 확장 / 방어 모듈 + `on_detect` / 단일영역 → per-function `__wbc_meta`.
