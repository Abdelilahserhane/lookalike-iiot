#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <pthread.h>
#include <time.h>
#include "ladder.h"
IEC_BOOL *bool_input[BUFFER_SIZE][8]; IEC_BOOL *bool_output[BUFFER_SIZE][8];
IEC_BYTE *byte_input[BUFFER_SIZE]; IEC_BYTE *byte_output[BUFFER_SIZE];
IEC_UINT *int_input[BUFFER_SIZE]; IEC_UINT *int_output[BUFFER_SIZE];
IEC_UDINT *dint_input[BUFFER_SIZE]; IEC_UDINT *dint_output[BUFFER_SIZE];
IEC_ULINT *lint_input[BUFFER_SIZE]; IEC_ULINT *lint_output[BUFFER_SIZE];
IEC_UINT *int_memory[BUFFER_SIZE]; IEC_UDINT *dint_memory[BUFFER_SIZE]; IEC_ULINT *lint_memory[BUFFER_SIZE];
IEC_ULINT *special_functions[BUFFER_SIZE];
pthread_mutex_t bufferLock = PTHREAD_MUTEX_INITIALIZER;
unsigned long long common_ticktime__;
unsigned char log_buffer[1000000]; int log_index;
uint8_t run_openplc = 1; bool run_modbus = true, run_dnp3, run_enip, run_pstorage;
uint16_t pstorage_polling; time_t start_time, end_time; uint8_t rpi_modbus_rts_pin;
char md5[] = "0"; unsigned long __tick;
extern "C" void openplc_log(char *m) {}
int processEnipMessage(unsigned char *b, int s) { return 0; }
static IEC_UINT regs[BUFFER_SIZE];
void startServer(uint16_t port, int protocol_type);
int main(int argc, char **argv) {
    for (int i = 0; i < BUFFER_SIZE; i++) { regs[i] = i; int_input[i] = &regs[i]; int_memory[i] = &regs[i]; }
    startServer(atoi(argv[1]), 0 /* MODBUS_PROTOCOL */);
}
#include <unistd.h>
void sleepms(int ms) { usleep(ms * 1000); }
#include <stddef.h>
#include <stdint.h>
uint16_t get_var_count(void) { return 0; }
size_t get_var_size(size_t) { return 0; }
void *get_var_addr(size_t) { return 0; }
void set_trace(size_t, bool, void *) {}
void set_endianness(uint8_t) {}
