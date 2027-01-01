add_executable(gadnet-whisper-worker worker.cpp)
target_link_libraries(gadnet-whisper-worker PRIVATE whisper)
target_compile_features(gadnet-whisper-worker PRIVATE cxx_std_17)
