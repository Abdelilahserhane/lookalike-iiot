"""Modbus exchange table of the field I/O of the process (addresses from 0).

The process behaves like a remote I/O block: the PLC read and write it over Modbus TCP, single slave
(unit id 1). Addresses never move; new ones are appended.

Integer units (unsigned 16-bit registers):
    level          : mm
    flow rates     : 0.1 L/min   (120 L/min -> 1200)
    speed, stroke  : 0.1 %       (100 %     -> 1000)
    temperature    : 0.1 °C      (20.0 °C   -> 200)
    power          : 0.1 kW
"""

CO_PUMP_RUN = 0
CO_PUMP2_RUN = 1
CO_HEATER_RUN = 2
CO_SIS_PUMPS_PERMIT = 3
CO_SIS_HEATER_PERMIT = 4
CO_SIS_DRAIN_OPEN = 5

DI_PUMP_RUNNING = 0
DI_LSH = 1
DI_LSL = 2
DI_OVERFLOW = 3
DI_PUMP2_RUNNING = 4
DI_PUMP1_FAULT = 5
DI_PUMP2_FAULT = 6
DI_LSHH = 7
DI_HEATER_ON = 8
DI_SIS_TRIP = 9
DI_SIS_ARMED = 10

IR_LEVEL_MM = 0
IR_Q_IN = 1
IR_Q_OUT = 2
IR_PUMP_SPEED = 3
IR_VALVE_POS = 4
IR_PUMP2_SPEED = 5
IR_TEMP = 6
IR_LEVEL2_MM = 7
IR_TEMP2 = 8
IR_Q_REQUEST = 9
IR_HEATER_KW = 10
IR_T_IN = 11

HR_PUMP_SPEED_SP = 0
HR_VALVE_SP = 1
HR_PUMP2_SPEED_SP = 2
HR_HEATER_SP = 3
HR_SIS_HEARTBEAT = 4

N_CO, N_DI, N_IR, N_HR = 8, 16, 16, 16

CO_DEFAULTS = {CO_SIS_PUMPS_PERMIT: True, CO_SIS_HEATER_PERMIT: True}
HR_DEFAULTS = {HR_PUMP_SPEED_SP: 1000, HR_VALVE_SP: 500, HR_PUMP2_SPEED_SP: 1000,
               HR_HEATER_SP: 1000}

M3S_TO_DL_MIN = 60_000 * 10


def u16(x: float) -> int:
    """Bounded rounding to an unsigned 16-bit register."""
    return max(0, min(0xFFFF, int(round(x))))
