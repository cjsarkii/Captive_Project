# ==========================================
# Captive Portal Firewall Project Makefile
# ==========================================

# 1. 컴파일러 및 플래그 설정
CC = gcc
# -Iinclude 플래그로 src 안의 .c 파일들이 헤더를 정상 참조하게 합니다.
CFLAGS = -Wall -g -O2 -Iinclude
# pcap과 멀티스레드 라이브러리 링크
LDFLAGS = -lpcap -pthread

# 2. 디렉터리 설정
SRC_DIR = src
INC_DIR = include
BUILD_DIR = build
BIN_DIR = bin

# 3. 소스 및 오브젝트 파일 동적 탐색
SRCS = $(wildcard $(SRC_DIR)/*.c)
OBJS = $(patsubst $(SRC_DIR)/%.c, $(BUILD_DIR)/%.o, $(SRCS))

# 4. 최종 실행 파일 이름 (F7 단축키 연동)
TARGET = $(BIN_DIR)/moduleTest

# ==========================================
# 빌드 규칙 (Build Rules)
# ==========================================

# 기본 실행 타겟
all: $(TARGET)

# 최종 실행 파일 링킹
$(TARGET): $(OBJS)
	@mkdir -p $(BIN_DIR)
	@echo "🔗 Linking final binary..."
	$(CC) $(CFLAGS) -o $@ $^ $(LDFLAGS)
	@echo "✨ Build Complete! Execute with: sudo ./$(TARGET)"

# 개별 .c 파일을 .o 파일로 컴파일
$(BUILD_DIR)/%.o: $(SRC_DIR)/%.c
	@mkdir -p $(BUILD_DIR)
	@echo "🔨 Compiling $<..."
	$(CC) $(CFLAGS) -c $< -o $@

# 🧹 [절대 안전 무결성 삭제 타겟] 변수 미사용 하드코딩
clean:
	@echo "🧹 지정된 폴더 내부만 안전하게 비웁니다..."
	rm -f build/*.o
	rm -f bin/moduleTest

# 🚀 실행 타겟
run: all
	@echo "🚀 Running $(TARGET)..."
	sudo ./$(TARGET)

# 🔍 Valgrind 메모리 누수 검사
valgrind: all
	@echo "🔍 Running Valgrind Memory Test..."
	@mkdir -p logs
	sudo valgrind --leak-check=full --show-leak-kinds=all --log-file=logs/valgrind.log ./$(TARGET)
	@echo "✅ Valgrind test complete. Check logs/valgrind.log for details."

# 📚 Doxygen 문서 자동 생성
doc:
	@echo "📚 Generating Doxygen API documentation..."
	doxygen Doxyfile
	@echo "📄 Documentation generated in ./html"

# 가짜 타겟 선언
.PHONY: all clean run valgrind doc