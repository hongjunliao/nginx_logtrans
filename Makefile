g++ -std=c++0x -O3 -Wall -c -fmessage-length=0 -MMD -MP -MF"src/nginx_logtrans.d" -MT"src/nginx_logtrans.o" -o "src/nginx_logtrans.o" "../src/nginx_logtrans.cpp"
g++  -o "nginx_logtrans"  ./src/nginx_logtrans.o 
