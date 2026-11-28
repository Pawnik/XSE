#pragma once

namespace xse {
class Emulator;

namespace runtime {
class GuestHeap;
void RegisterGuestCRT(Emulator& emulator);
void RegisterGuestFormattedOutput(Emulator& emulator, GuestHeap& heap);
}
}
