# 포맷별 압축·압축해제 현황 조사 (2026-12-14)

## BamArc (ziplib 단일 크레이트)

읽기와 쓰기가 모두 있는 형식은 ZIP, 7Z(sevenz-rust2 사용), TAR와 TAR.GZ/BZ2/XZ/ZSTD, GZIP, BZIP2, XZ, ZSTD, LZ4, LZ5, BROTLI, LZMA, DEFLATE64, PPMd(단일 스트림), EGG, CPIO, ASAR이다.

읽기만 있는 형식은 RAR(RAR5 비솔리드 비암호화만), CAB, ISO, WIM, MSI, NSIS, UDF, ARJ, LZH, ALZ, RPM, DEB, IMG이다.

남은 명시적 오류는 RAR 솔리드 압축 해제와 RAR 암호화 항목과 RAR4와 솔리드 ESD와 UDF 타입 2 파티션 맵과 EGG AZO 쓰기이다.

## BamZip (bamarc-backend 백엔드별)

쓰기가 있는 형식은 ZIP, 7Z, TAR, 단일 스트림 코덱들, SFX이다.

읽기만 있는 형식은 RAR(unarc-rs), ARJ(unarc-rs), LZH(delharc), CAB(cab 크레이트), ISO(iso9660), WIM(wim), MSI(cfb), NSIS(nsis), ASAR(asar), CPIO(cpio), DEB(ar), RPM(cpio), Z(newtua-lzw-z), ALZ, EGG, IMG, UDF이다.

## 구현 순서

1. BamArc에 RAR5 쓰기(저장과 LZSS 인코더)를 넣고 솔리드 압축 해제를 구현한다.
2. BamArc에 CAB(저장과 MSZIP), ARJ(저장), LZH(저장), DEB, RPM, WIM(저장), ISO(기본 이미지) 쓰기를 넣는다.
3. BamArc ziplib 크레이트 전체를 BamZip의 `bamarc-format` 크레이트로 복사해 넣고 백엔드를 얇은 파일 어댑터로 바꾼다.
4. 어댑터 교체가 끝나면 unarc-rs와 delharc와 cab과 iso9660과 wim과 cfb와 nsis와 asar와 ar과 cpio 크레이트 의존성을 제거한다.
5. RAR4 읽기와 RAR 암호화와 NSIS 쓰기와 MSI 쓰기와 UDF 쓰기는 규격이 크고 참조 구현이 필요한 단계로 남긴다.

## 실행 결과 추신

- PPMd8 자체 구현을 마쳤고 BamZip과 BamArc 모두에서 ppmd-rust 의존성을 제거했습니다.
- BamArc에 RAR5 쓰기와 솔리드 해제, ARJ 리더 수정과 쓰기, CAB와 LZH와 DEB와 RPM과 ISO 쓰기를 추가했습니다.
- BamZip에 ziplib 전체를 `bamarc-format`으로 복사해 넣고 백엔드 열다섯 개를 어댑터로 교체했습니다.
- 남은 외부 의존성은 sevenz-rust2와 zip과 tar와 wim과 unarc-rs(RAR4 폴백)와 goblin과 compcol과 newtua-lzw-z입니다.
