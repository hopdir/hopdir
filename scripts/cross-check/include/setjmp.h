/* Stub for cross-target `cargo check` only (ADR 0016). Never linked. */
#pragma once
typedef struct { unsigned long long _b[32]; } jmp_buf[1];
int setjmp(jmp_buf env);
void longjmp(jmp_buf env, int val);
