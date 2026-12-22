# Fuzzing

A harness is a libFuzzer entry point. `targets/tlv` is a parser with planted
bugs, for checking that the pipeline works.

```bash
uv run mobius fuzz build targets/tlv/tlv.cpp harnesses/tlv_fuzzer.cpp -o workspace/tlv_fuzzer
mkdir -p workspace/corpus && cp targets/tlv/seed workspace/corpus/
uv run mobius fuzz run workspace/tlv_fuzzer --corpus workspace/corpus --crashes workspace/crashes
uv run mobius fuzz triage workspace/tlv_fuzzer workspace/crashes --minimised workspace/minimised
```

## On the emulator

Build with the NDK, then pass `--serial` to `run` and `triage`. Android reports
crashes as module offsets; `triage --ndk` resolves them with the unstripped host
binary.

```bash
uv run mobius fuzz build targets/tlv/tlv.cpp harnesses/tlv_fuzzer.cpp \
  -o workspace/tlv_android --ndk "$ANDROID_NDK"
uv run mobius fuzz run workspace/tlv_android --corpus workspace/corpus \
  --crashes workspace/crashes-android --serial emulator-5554
uv run mobius fuzz triage workspace/tlv_android workspace/crashes-android \
  --serial emulator-5554 --ndk "$ANDROID_NDK"
```

## AFL++

`--engine afl` builds the same harness with `afl-clang-fast++` for the host. Run
it with `afl-fuzz`, then triage its `crashes` directory with `mobius fuzz triage`.
