#ifndef DOSBOX_IW_AUTOMATION_H
#define DOSBOX_IW_AUTOMATION_H

/*
 * Headless deterministic automation harness hooks for DOSBox-X.
 *
 * Activation:
 *   Only active when environment variable DBXA_DIR points to a directory
 *   containing script.txt. Otherwise every hook is a fast no-op.
 *
 * Required call sites in DOSBox-X:
 *   1. Machine boot / reset (e.g. src/ints/bios.cpp BIOS_Reset or src/dosbox.cpp):
 *        AUTOMATION_OnReset();
 *   2. INT 16h handler (src/ints/bios_keyboard.cpp INT16_Handler) when the
 *      program polls (AH=00h/01h/10h/11h) and the BIOS keyboard buffer is empty:
 *        AUTOMATION_NoteKbdPollEmpty();
 *   3. INT 21h dispatcher (src/dos/dos.cpp DOS_21Handler) on every call:
 *        AUTOMATION_NoteInt21();
 */

void AUTOMATION_OnReset(void);
void AUTOMATION_NoteKbdPollEmpty(void);
void AUTOMATION_NoteInt21(void);
void AUTOMATION_NoteInt67(void);

#endif /* DOSBOX_IW_AUTOMATION_H */
