#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "src/hmac.h"

int main(void){
    const char* key = "SECRET_TEST_XXX"; 
    const char* msg = "Hello world!";
    const size_t size = strlen(key);

    if(hmac(SHA256, (uint8_t*) key, size, (uint8_t*)msg)){
        
    }
    
    return 0;
}