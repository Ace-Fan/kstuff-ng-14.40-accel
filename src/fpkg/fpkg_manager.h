#pragma once

void fpkg_manager_prewarm_a53(void);
void fpkg_manager_wait_prewarm(void);
int fpkg_manager_prepare_resume_gate(void);
int fpkg_manager_start_power_monitor(void);
int fpkg_manager_firmware_supported(void);
void fpkg_manager_run_power_monitor(void);
