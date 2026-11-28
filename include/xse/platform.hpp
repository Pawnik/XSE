#pragma once

#include <windows.h>
#include <functional>

namespace xse::platform {

HWND CreateMainWindow(HINSTANCE instance, int showCommand);

int RunMessageLoop(const std::function<void()>& frameCallback);

}