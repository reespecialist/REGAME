#ifndef REGAME_PROTOCOL_H
#define REGAME_PROTOCOL_H

#include <stdint.h>

#define REGAME_MAGIC   0x52474D45u /* 'RGME' */
#define REGAME_VERSION 1u
#define REGAME_SOCKET  "regame_ipc"

enum RegameMsgType {
    REGAME_MSG_HELLO  = 1,
    REGAME_MSG_PING   = 2,
    REGAME_MSG_READ   = 3,
    REGAME_MSG_RESULT = 4
};

enum RegameStatus {
    REGAME_OK       = 0,
    REGAME_BUSY     = 1,
    REGAME_REJECTED = 2,
    REGAME_TIMEOUT  = 3
};

typedef struct __attribute__((packed)) {
    uint32_t magic;
    uint8_t  version;
    uint8_t  type;
    uint16_t length;
} RegameHeader;

typedef struct __attribute__((packed)) {
    uint32_t pid;
    uint32_t profile_ok;
    uint64_t lib_base;
} RegameHello;

typedef struct __attribute__((packed)) {
    uint32_t id;
    uint32_t arg0;
    uint64_t arg1;
} RegameRequest;

typedef struct __attribute__((packed)) {
    uint32_t id;
    uint32_t status;
    uint64_t value;
    char     message[64];
} RegameResult;

#endif /* REGAME_PROTOCOL_H */
