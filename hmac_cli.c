#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "src/hmac.h"

int main(void){
    const char* key = "SECRET_TEST_XXX"; 
    const char* msg = "Hello world!";
    uint8_t* signature[32] = {0};

    if(hmac(SHA256, (uint8_t*) key, strlen(key), (uint8_t*)msg, strlen(msg), signature)){
        
    }
    
    return 0;
}