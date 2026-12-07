(* PLC-2 v3 (P2) : vanne de vidange XV-101 + régulation de température (H-101).
   E/S du procédé : esclave Modbus "process" (172.30.10.10:502), lu toutes les 100 ms.
   - Vanne : recopie de la consigne valve_sp.
   - Chauffe : thermostat tout-ou-rien autour de temp_sp (± temp_hyst), coupé si
     le niveau est trop bas (verrouillage de conduite, distinct de la sécurité).
   La fonction de sécurité de P1 est passée au PLC-3 (SIS indépendant).
   Paramètres : registres de maintien à partir de 1024 (%MW0...). HR 1025..1027
   (ex-sécurité P1) sont réservés et ignorés. *)
PROGRAM plc2_vanne_chauffe
  VAR
    (* --- Entrées venant du procédé (DI 0..8, IR 0..6) --- *)
    p1_running   AT %IX100.0 : BOOL;
    lsh          AT %IX100.1 : BOOL;
    lsl          AT %IX100.2 : BOOL;
    overflow     AT %IX100.3 : BOOL;
    p2_running   AT %IX100.4 : BOOL;
    p1_fault     AT %IX100.5 : BOOL;
    p2_fault     AT %IX100.6 : BOOL;
    lshh         AT %IX100.7 : BOOL;
    heater_on    AT %IX100.8 : BOOL;
    level_mm     AT %IW100 : UINT;
    q_in         AT %IW101 : UINT;
    q_out        AT %IW102 : UINT;
    p1_speed_fb  AT %IW103 : UINT;
    valve_fb     AT %IW104 : UINT;
    p2_speed_fb  AT %IW105 : UINT;
    temp         AT %IW106 : UINT;   (* 0,1 °C *)
    (* --- Sorties vers le procédé (coil 2, HR 1) --- *)
    heater_cmd   AT %QX100.0 : BOOL;
    valve_out    AT %QW100 : UINT;
    (* --- Paramètres --- *)
    valve_sp     AT %MW0 : UINT;     (* HR 1024 : ouverture vanne, 0,1 % (défaut 500) *)
    reserved1    AT %MW1 : UINT;     (* HR 1025..1027 réservés (ex-sécurité P1) *)
    reserved2    AT %MW2 : UINT;
    reserved3    AT %MW3 : UINT;
    temp_sp      AT %MW4 : UINT;     (* HR 1028 : consigne, 0,1 °C (défaut 200) *)
    temp_hyst    AT %MW5 : UINT;     (* HR 1029 : hystérésis, 0,1 °C (défaut 5) *)
    heater_mode  AT %MW6 : UINT;     (* HR 1030 : 0 auto, 1 arrêt forcé, 2 marche forcée *)
    heater_minlvl AT %MW7 : UINT;    (* HR 1031 : niveau mini pour chauffer, mm (défaut 300) *)
    (* --- État publié --- *)
    heater_out   AT %MW8 : UINT;     (* HR 1032 : commande envoyée (0/1) *)
    temp_alarm   AT %MW9 : UINT;     (* HR 1033 : 1 = écart > 5 °C à la consigne depuis 2 min *)
  END_VAR
  VAR
    (* --- Interne --- *)
    heat      : BOOL := FALSE;
    init_done : BOOL := FALSE;
    lo        : UINT := 0;
    dev_big   : BOOL := FALSE;
    t_alarm   : TON;
  END_VAR

  IF NOT init_done THEN
    IF valve_sp = 0 THEN valve_sp := 500; END_IF;
    IF temp_sp = 0 THEN temp_sp := 200; END_IF;
    IF temp_hyst = 0 THEN temp_hyst := 5; END_IF;
    IF heater_minlvl = 0 THEN heater_minlvl := 300; END_IF;
    init_done := TRUE;
  END_IF;

  valve_out := valve_sp;

  (* Thermostat avec hystérésis *)
  IF temp_sp > temp_hyst THEN lo := temp_sp - temp_hyst; ELSE lo := 0; END_IF;
  IF temp <= lo THEN
    heat := TRUE;
  ELSIF temp >= temp_sp + temp_hyst THEN
    heat := FALSE;
  END_IF;

  IF heater_mode = 1 THEN
    heater_cmd := FALSE;
  ELSIF heater_mode = 2 THEN
    heater_cmd := level_mm >= heater_minlvl;
  ELSE
    heater_cmd := heat AND (level_mm >= heater_minlvl);
  END_IF;

  (* Alarme d'écart (information opérateur, sans action) *)
  dev_big := (temp + 50 < temp_sp) OR (temp > temp_sp + 50);
  t_alarm(IN := dev_big, PT := T#120s);

  IF heater_cmd THEN heater_out := 1; ELSE heater_out := 0; END_IF;
  IF t_alarm.Q THEN temp_alarm := 1; ELSE temp_alarm := 0; END_IF;
END_PROGRAM


CONFIGURATION Config0
  RESOURCE Res0 ON PLC
    TASK Main(INTERVAL := T#50ms, PRIORITY := 0);
    PROGRAM Inst0 WITH Main : plc2_vanne_chauffe;
  END_RESOURCE
END_CONFIGURATION
