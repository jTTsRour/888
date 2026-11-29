// A deliberately idle process used only by test_win_process.py.
// No game code, UI, privileges, hooks, or protection changes.
#define WIN32_LEAN_AND_MEAN
#include <windows.h>

int main() {
    Sleep(INFINITE);
    return 0;
}
