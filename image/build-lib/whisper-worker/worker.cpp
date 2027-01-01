#include "whisper.h"

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

static bool read_exact(void *buffer, size_t length) {
    return std::fread(buffer, 1, length, stdin) == length;
}

static bool reply(const std::string &text) {
    const uint32_t size = static_cast<uint32_t>(text.size());
    const unsigned char header[4] = {
        static_cast<unsigned char>(size), static_cast<unsigned char>(size >> 8),
        static_cast<unsigned char>(size >> 16), static_cast<unsigned char>(size >> 24)};
    return std::fwrite(header, 1, 4, stdout) == 4 &&
           std::fwrite(text.data(), 1, text.size(), stdout) == text.size() &&
           std::fflush(stdout) == 0;
}

static void quiet_log(enum ggml_log_level, const char *, void *) {}

int main(int argc, char **argv) {
    if (argc != 2) return 2;
    whisper_log_set(quiet_log, nullptr);
    auto config = whisper_context_default_params();
    config.use_gpu = false;
    auto *context = whisper_init_from_file_with_params(argv[1], config);
    if (!context) return 3;
    if (std::fwrite("RDY1", 1, 4, stdout) != 4 || std::fflush(stdout)) {
        whisper_free(context);
        return 4;
    }
    int status = 0;
    unsigned char header[4];
    while (read_exact(header, 4)) {
        const uint32_t size = uint32_t(header[0]) | uint32_t(header[1]) << 8 |
                              uint32_t(header[2]) << 16 | uint32_t(header[3]) << 24;
        char language[3] = {};
        if (!size || size > 960000 || size % 2 || !read_exact(language, 2) ||
            (std::strcmp(language, "pl") && std::strcmp(language, "en"))) {
            status = 5;
            break;
        }
        std::vector<unsigned char> pcm(size);
        if (!read_exact(pcm.data(), size)) { status = 5; break; }
        std::vector<float> samples(size / 2);
        for (size_t i = 0; i < samples.size(); ++i) {
            const int value = int(pcm[2 * i]) | int(pcm[2 * i + 1]) << 8;
            samples[i] = float(value >= 32768 ? value - 65536 : value) / 32768.0f;
        }
        if (samples.size() < 16000) samples.resize(16000, 0.0f);
        auto params = whisper_full_default_params(WHISPER_SAMPLING_GREEDY);
        params.n_threads = 3;
        params.language = language;
        params.no_context = true;
        params.no_timestamps = true;
        params.print_progress = false;
        params.print_realtime = false;
        params.print_timestamps = false;
        params.print_special = false;
        params.audio_ctx = size <= 320000 ? 768 : 0;
        params.greedy.best_of = 1;
        params.temperature_inc = 0.0f;
        if (whisper_full(context, params, samples.data(), int(samples.size()))) {
            status = 6;
            break;
        }
        std::string text;
        for (int i = 0; i < whisper_full_n_segments(context); ++i) {
            text += whisper_full_get_segment_text(context, i);
            if (text.size() > 16384) break;
        }
        if (text.size() > 16384 || !reply(text)) { status = 7; break; }
    }
    whisper_free(context);
    return status;
}
