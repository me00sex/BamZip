<!-- 의존성 전부 제거 작업 체크리스트 -->
# 의존성 전부 제거 체크리스트

## 1단계 자가완결

- [x] 미정의였던 목표 항목을 문서 목록에서 삭제한다.
- [x] open-ziplib 엔진 여덟 크레이트를 BamZip 레포 안으로 복사한다.
- [x] bamzip-core의 경로 의존성을 레포 내부 경로로 바꾼다.
- [x] cargo test -p bamzip-core 통과를 확인한다.
- [x] 엔진 테스트 33개 통과와 제품 크레이트 컴파일 통과를 확인했다.

## 2단계 코덱 자체 구현

- [x] CRC32를 자체 구현으로 교체한다.
- [x] LZ4 프레임 코덱을 자체 구현으로 교체한다.
- [x] CRC32 직접 선언은 제거했고 zip 크레이트 내부의 CRC 계산은 zip 자체 구현 단계에서 제거된다.
- [x] Deflate와 zlib와 GZip 코덱을 자체 구현으로 교체한다.
- [x] flate2 직접 선언은 제거했고 zip 크레이트 내부의 Deflate는 zip 자체 구현 단계에서 제거된다.
- [x] BZip2 코덱을 자체 구현으로 교체한다.
- [x] bzip2 직접 선언은 제거했고 zip 크레이트 내부의 BZip2는 zip 자체 구현 단계에서 제거된다.
- [x] Brotli 디코더를 자체 구현으로 교체한다.
- [x] Brotli 압축은 압축 없는 메타 블록만 쓰는 자체 인코더로 교체했고 사전 자료는 참조 소스에서 추출해 레포 안에 넣었다.
- [x] LZMA와 XZ 컨테이너를 자체 구현으로 교체한다.
- [x] 두 인코더가 압축 없이 쓰지만 생성 흐름은 표준과 호환된다.
- [x] Zstd 코덱을 자체 구현으로 교체한다.
- [x] Zstd 압축은 원본 블록만 쓰는 자체 인코더로 교체했고 프레임 검사값은 검증하지 않는다.
- [x] PPMd8 코덱(디코더와 인코더)을 자체 구현으로 교체했다.
- [x] 7z 컨테이너를 자체 구현으로 교체한다. BamArc에 자체 7z 읽기와 쓰기를 구현했고 BamZip 복사본에 동기화했다. BamZip 백엔드의 sevenz-rust2 폴백은 비밀번호 만들기 경로에 남아 있다.
- [x] 나머지 포맷 어댑터 크레이트를 자체 구현으로 교체했다. 모든 백엔드가 자체 엔진 어댑터로 동작한다.

## 3단계 GUI 자체 구현

- [ ] egui와 eframe을 자체 창 구현으로 교체한다.
- [x] image와 chrono 등 표시용 크레이트를 자체 구현으로 교체했다. PNG 디코더와 날짜·시각을 자체 구현했다.
- [x] windows-sys를 직접 호출 선언으로 교체했다. winffi 모듈에 선언을 모았다.

## 4단계와 5단계

- [ ] 7z.exe 폴백을 제거한다. 자체 엔진이 분할 볼륨(RAR 멀티볼륨)과 극단 자료를 모두 읽으면 제거한다.
- [x] 네트워크 차단 클린 빌드를 통과한다. 새 대상 폴더에서 offline·locked로 워크스페이스 빌드가 통과했다(로컬 레지스트리 캐시 전제).
- [ ] Cargo.lock 외부 패키지 0개를 확인한다. egui 트리와 unarc-rs 폴백 트리가 남아 있어 보류한다.

## BamArc 이식과 버그 수정

- [x] 자체 코덱 일체를 `D:\AI\ziplib\BamArc`의 `ziplib` 크레이트로 이식했습니다.
- [x] BZip2 1차 런 디코더의 반복 수 병합 버그를 수정하고 회귀 테스트를 추가했습니다.
- [x] Deflate 인코더의 저장 블록 선택 비용 비교를 수정했습니다.
- [x] BamArc 전체 테스트 97개와 BamZip 코덱 테스트 26개가 통과한 것을 확인했습니다.

## PPMd8 자체 구현

- [x] 참조 인코더(ppmd-rust)로 만든 테스트 자료를 고정하고 디코더와 인코더가 바이트 단위로 같은지 검증한다.
- [x] 메모리 복원 방식(Restart와 CutOff)별로 작은 메모리에서 복원이 걸리는 자료를 검증한다.
- [x] `bamarc-codec`에 PPMd8 모듈을 넣고 `StreamCodec::Ppmd`로 연결한다.
- [x] `bamarc-backend`의 독립 스트림 백엔드를 자체 구현으로 교체한다.
- [x] BamZip 워크스페이스에서 ppmd-rust 직접 의존성을 제거한다.
- [x] 같은 구현을 BamArc `ziplib` 크레이트로 이식하고 ppmd-rust 의존성을 제거한다.
- [x] 전체 테스트와 기능별 컴파일을 다시 확인한다.

## 포맷 쓰기 추가와 어댑터 교체

- [x] BamArc에 RAR5 쓰기(저장과 LZSS 인코더)와 솔리드 해제를 구현했다.
- [x] BamArc에 ARJ, CAB, LZH, DEB, RPM, ISO 쓰기를 추가했다.
- [x] BamZip에 BamArc ziplib 전체를 `bamarc-format` 크레이트로 복사해 넣었다.
- [x] 백엔드 열다섯 개를 자체 포맷 엔진 어댑터로 교체했다.
- [x] delharc와 cab과 iso9660과 cfb와 nsis와 asar와 ar과 cpio 직접 의존성을 제거했다.
- [x] RAR와 ARJ는 참조 디코더(unarc-rs)로 만든 파일이 자체 쓰기 결과를 읽지 못하는 경우에만 폴백한다.
- [x] RAR5 암호화 읽기를 자체 구현으로 교체한다. 파일 암호화와 헤더 암호화를 모두 구현했고 비밀번호 자료 셋으로 검증했다.
- [x] RAR4 압축 자료 읽기를 자체 구현으로 교체했다. unpack 15와 20/26과 29의 LZ와 PPMd와 VM 필터와 솔리드와 암호 데이터·헤더를 자체 엔진으로 풀고 참조 라이터와 실제 파일 셋으로 검증했다. 폴백은 분할 볼륨만 남긴다.
- [x] ARJ 압축 방식 1부터 3의 복호화를 실제 파일로 검증한다.
- [x] WIM 쓰기를 자체 구현한다. 저장 방식 자원으로 쓰며 참조 엔진(wim 크레이트)으로 만든 파일을 읽어 검증했다.
- [x] MSI 쓰기를 자체 구현한다.
- [x] UDF 쓰기를 자체 구현한다.
- [x] NSIS 쓰기를 자체 구현한다.
- [x] ZIP 백엔드에서 zip 크레이트 폴백을 제거했다. AES-192를 엔진에 추가했다.
- [x] WIM 백엔드에서 wim 크레이트 폴백을 제거했다.
- [x] 7z 비밀번호 만들기를 자체 엔진으로 교체했다. 읽기 폴백(sevenz-rust2)은 미지원 코더용으로 남겨 두었다.
- [x] Deflate64와 SFX(goblin)와 Z(newtua-lzw-z) 백엔드를 자체 구현으로 교체했다.
- [x] bamarc-api와 백엔드의 thiserror와 serde_json 직접 의존성을 제거했다.
- [x] 시험용 tempfile 의존성을 표준 라이브러리 임시 디렉터리 도우미로 교체했다.
- [x] bamzip-core의 zip과 tar 핸들러를 엔진으로 교체했다. 인코딩 다시 지정은 원본 이름 바이트를 보관해 유지했고, zip과 tar 직접 의존성을 제거했다. 워크스페이스 전체 테스트가 통과했다.
- [x] Lizard/LZ5(compcol)를 자체 엔진 코덱으로 교체했다. compcol 의존성을 제거했다.
- [x] ARJ 암호화 자료 읽기를 자체 구현으로 교체했다. Garble과 GOST40을 모두 풀고 참조 구현으로 만든 암호 파일과 대조했다.
- [ ] GUI를 자체 창으로 교체한다. GUI 인접 의존성(windows-sys와 winreg와 serde_json과 rfd와 image와 embed-resource)은 자체 FFI와 구현으로 교체했지만 egui 창 자체는 남아 있다.

## bamzip-core 무의존성과 GUI 인접 의존 교체

- [x] bamzip-core의 easy 의존성(thiserror와 dunce와 walkdir과 filetime과 winreg 조회와 unicode-general-category)을 자체 구현으로 교체했다.
- [x] 인코딩 변환표와 날짜·시각을 자체 구현으로 교체했다. encoding_rs와 chrono 직접 의존성을 제거했고 bamzip-core는 외부 의존성이 없다.
- [x] GUI 인접 의존성을 자체 구현으로 교체했다. Win32 FFI 공용 모듈과 최소 JSON과 Win32 대화 상자와 PNG 디코더와 자체 rc 빌드를 썼고 windows-sys와 winreg와 serde_json과 rfd와 image와 embed-resource를 제거했다.

## 모든 포맷 압축과 분할 압축

- [x] 압축 만들기를 모든 엔진 포맷으로 넓혔다. RAR과 EGG와 ARJ와 LZH와 CAB과 ISO와 DEB와 RPM과 MSI와 NSIS와 UDF와 IMG와 ASAR와 CPIO와 LZ4와 LZ5와 Lizard와 Brotli와 LZMA를 대화상자와 명령줄에서 만들 수 있다. ALZ와 Z와 Deflate64 단독 파일과 PPMd 단독 스트림은 쓰기 경로가 없어 제외한다.
- [x] 분할 압축을 배선했다. 압축 대화상자의 분할 크기(MB)와 명령줄의 --volume-size가 ZIP과 TAR 핸들러와 백엔드 생성까지 이어진다. 분할 집합은 엔진 리더가 이어 붙여 읽으며 ZIP은 볼륨 파일로도 연다.
