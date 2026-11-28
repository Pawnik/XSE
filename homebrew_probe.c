__attribute__((naked, used))
void entry(void)
{
    __asm__ volatile(
        "movl $0x58434553, %eax\n\t"
        "ret\n\t"
    );
}