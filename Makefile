APP = cryptodetect
SRC_DIR = src
CLANG = clang
CXX = g++
BPFTOOL = bpftool

BPF_CFLAGS = -g -O2 -target bpf -D__TARGET_ARCH_x86
CXX_FLAGS = -g -O2 -Wall
LIBS = -lbpf -lelf -lz

all: $(APP)

$(SRC_DIR)/$(APP).bpf.o: $(SRC_DIR)/$(APP).bpf.c
	$(CLANG) $(BPF_CFLAGS) -c $< -o $@

$(SRC_DIR)/$(APP).skel.h: $(SRC_DIR)/$(APP).bpf.o
	$(BPFTOOL) gen skeleton $< > $@

$(APP): $(SRC_DIR)/$(APP).skel.h $(SRC_DIR)/main.cpp
	$(CXX) $(CXX_FLAGS) $(SRC_DIR)/main.cpp -o $(APP) $(LIBS)

clean:
	rm -f $(SRC_DIR)/*.o $(SRC_DIR)/*.skel.h $(APP)
