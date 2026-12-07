(* PLC-1 : régulation du niveau de la cuve, deux pompes P-101 / P-102.
   E/S du procédé : esclave Modbus "process" (172.30.10.10:502), lu toutes les 100 ms.
   Paramètres : registres de maintien à partir de 1024 (%MW0...). *)
PROGRAM plc1_niveau
  VAR
    (* --- Entrées venant du procédé (DI 0..6, IR 0..9) --- *)
    p1_running    AT %IX100.0 : BOOL;
    lsh           AT %IX100.1 : BOOL;
    lsl           AT %IX100.2 : BOOL;
    overflow      AT %IX100.3 : BOOL;
    p2_running    AT %IX100.4 : BOOL;
    p1_fault      AT %IX100.5 : BOOL;
    p2_fault      AT %IX100.6 : BOOL;
    level_mm      AT %IW100 : UINT;
    q_in          AT %IW101 : UINT;
    q_out         AT %IW102 : UINT;
    p1_speed_fb   AT %IW103 : UINT;
    valve_fb      AT %IW104 : UINT;
    p2_speed_fb   AT %IW105 : UINT;
    temp_fb       AT %IW106 : UINT;
    level2_fb     AT %IW107 : UINT;
    temp2_fb      AT %IW108 : UINT;
    q_dem         AT %IW109 : UINT;
    (* --- Sorties vers le procédé (coils 0..1, HR 0) --- *)
    p1_cmd        AT %QX100.0 : BOOL;
    p2_cmd        AT %QX100.1 : BOOL;
    pump_speed_out AT %QW100 : UINT;
    (* --- Paramètres (HR 1024..1028, comme en P1) --- *)
    sp_low        AT %MW0 : UINT;   (* seuil bas, mm (défaut 800) *)
    sp_high       AT %MW1 : UINT;   (* seuil haut, mm (défaut 1200) *)
    pump_speed_sp AT %MW2 : UINT;   (* vitesse P-101, 0,1 % (défaut 1000) *)
    mode          AT %MW3 : UINT;   (* 0 = auto, 1 = manuel *)
    manual_cmd    AT %MW4 : UINT;   (* manuel : bit 0 = P-101, bit 1 = P-102 *)
    reserved5     AT %MW5 : UINT;   (* HR 1029 réservé (ex-trip P1), ignoré *)
    (* --- État publié (HR 1030..1031, comme en P1) --- *)
    demand_out    AT %MW6 : UINT;   (* demande de marche calculée (0/1) *)
    pump_out      AT %MW7 : UINT;   (* commandes envoyées : bit 0 = P-101, bit 1 = P-102 *)
    (* --- Paramètres P2 (HR 1032..1033) --- *)
    duty_sel      AT %MW8 : UINT;   (* 0 = alternance, 1 = P-101, 2 = P-102 *)
    assist_delta  AT %MW9 : UINT;   (* appoint sous sp_low - assist_delta, mm (défaut 100) *)
    (* --- État P2 (HR 1034..1036) --- *)
    duty_now      AT %MW10 : UINT;  (* pompe de service (1 ou 2) *)
    assist_out    AT %MW11 : UINT;  (* appoint actif (0/1) *)
    starts_count  AT %MW12 : UINT;  (* nombre de cycles de remplissage *)
    (* --- Supervision (HR 1037..1038) --- *)
    alarm_high    AT %MW13 : UINT;  (* seuil d'alarme haute, mm (défaut 1300) *)
    run_time_s    AT %MW14 : UINT;  (* durée de marche cumulée du groupe, s *)
  END_VAR
  VAR
    (* --- Interne (matiec : variables non localisées dans un bloc séparé) --- *)
    demand     : BOOL := FALSE;
    demand_old : BOOL := FALSE;
    assist     : BOOL := FALSE;
    init_done  : BOOL := FALSE;
    duty       : UINT := 1;
    main_p     : UINT := 1;
    assist_lvl : UINT := 0;
    t_assist   : TON;
    t_sec      : TON;            (* impulsion de 1 s pour la durée de marche *)
    pulse      : BOOL := FALSE;
    t_start    : TON;            (* 2 s après démarrage : entrées encore à 0 *)
  END_VAR

  IF NOT init_done THEN
    IF sp_low = 0 THEN sp_low := 800; END_IF;
    IF sp_high = 0 THEN sp_high := 1700; END_IF;
    IF pump_speed_sp = 0 THEN pump_speed_sp := 1000; END_IF;
    IF assist_delta = 0 THEN assist_delta := 100; END_IF;
    IF alarm_high = 0 THEN alarm_high := 1300; END_IF;
    init_done := TRUE;
  END_IF;

  (* Au démarrage, les entrées valent 0 tant que le procédé n'a pas été lu :
     on attend 2 s pour ne pas déclencher un faux cycle de remplissage *)
  t_start(IN := TRUE, PT := T#2s);

  (* Tout-ou-rien avec hystérésis *)
  IF NOT t_start.Q THEN
    demand := FALSE;
  ELSIF level_mm <= sp_low THEN
    demand := TRUE;
  ELSIF level_mm >= sp_high THEN
    demand := FALSE;
  END_IF;

  (* Nouveau cycle : alternance de la pompe de service *)
  IF demand AND NOT demand_old THEN
    starts_count := starts_count + 1;
    IF duty_sel = 0 THEN
      IF duty = 1 THEN duty := 2; ELSE duty := 1; END_IF;
    END_IF;
  END_IF;
  demand_old := demand;
  IF duty_sel = 1 OR duty_sel = 2 THEN duty := duty_sel; END_IF;

  (* Secours : la pompe de service en défaut est remplacée par l'autre *)
  main_p := duty;
  IF duty = 1 AND p1_fault AND NOT p2_fault THEN main_p := 2; END_IF;
  IF duty = 2 AND p2_fault AND NOT p1_fault THEN main_p := 1; END_IF;

  (* Appoint : niveau trop bas malgré la pompe de service *)
  IF sp_low > assist_delta THEN
    assist_lvl := sp_low - assist_delta;
  ELSE
    assist_lvl := 0;
  END_IF;
  t_assist(IN := demand AND (level_mm <= assist_lvl), PT := T#10s);
  IF t_assist.Q THEN
    assist := TRUE;
  ELSIF NOT demand OR level_mm >= sp_low THEN
    assist := FALSE;
  END_IF;

  IF NOT t_start.Q THEN
    p1_cmd := FALSE;
    p2_cmd := FALSE;
  ELSIF mode = 0 THEN
    p1_cmd := demand AND (main_p = 1 OR assist);
    p2_cmd := demand AND (main_p = 2 OR assist);
  ELSE
    p1_cmd := (manual_cmd MOD 2) = 1;
    p2_cmd := ((manual_cmd / 2) MOD 2) = 1;
  END_IF;
  pump_speed_out := pump_speed_sp;

  (* Durée de marche cumulée : une seconde comptée par impulsion pendant la demande *)
  t_sec(IN := demand AND NOT pulse, PT := T#1s);
  pulse := t_sec.Q;
  IF pulse THEN run_time_s := run_time_s + 1; END_IF;

  (* État publié *)
  IF demand THEN demand_out := 1; ELSE demand_out := 0; END_IF;
  pump_out := 0;
  IF p1_cmd THEN pump_out := pump_out + 1; END_IF;
  IF p2_cmd THEN pump_out := pump_out + 2; END_IF;
  duty_now := main_p;
  IF assist THEN assist_out := 1; ELSE assist_out := 0; END_IF;
END_PROGRAM


CONFIGURATION Config0
  RESOURCE Res0 ON PLC
    TASK Main(INTERVAL := T#50ms, PRIORITY := 0);
    PROGRAM Inst0 WITH Main : plc1_niveau;
  END_RESOURCE
END_CONFIGURATION
