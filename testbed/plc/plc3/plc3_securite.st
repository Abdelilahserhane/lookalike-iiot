(* PLC-3 v1 (P2) : automate de sécurité (SIS) indépendant.
   E/S du procédé : esclave Modbus "process" (172.30.10.10:502), lu toutes les 100 ms.
   Il lit ses PROPRES capteurs (LT-102, TT-102, LSHH) et agit directement sur le
   procédé, sans passer par les PLC de conduite :
     - niveau très haut (LSHH ou LT-102 >= lvl_trip) : pompes interdites et vanne
       ouverte en grand, jusqu'à LT-102 < lvl_trip - lvl_hyst ;
     - température très haute (TT-102 >= temp_trip) : chauffe interdite, jusqu'à
       TT-102 < temp_trip - temp_hyst ;
     - niveau très bas (LT-102 <= low_trip) : chauffe interdite (marche à sec) ;
     - signal de vie écrit à chaque cycle : s'il cesse (PLC-3 arrêté, en STOP ou
       en cours de téléversement), le procédé coupe pompes et chauffe (repli sûr).
   Diagnostic : écart LT-101 / LT-102 > discrep_mm pendant 5 s -> alarme (sans action).
   bypass = 1 : fonctions de sécurité inhibées (maintenance), signal de vie maintenu.
   Paramètres : registres de maintien à partir de 1024 (%MW0...). *)
PROGRAM plc3_securite
  VAR
    (* --- Entrées venant du procédé (DI 0..10, IR 0..8) --- *)
    p1_running   AT %IX100.0 : BOOL;
    lsh          AT %IX100.1 : BOOL;
    lsl          AT %IX100.2 : BOOL;
    overflow     AT %IX100.3 : BOOL;
    p2_running   AT %IX100.4 : BOOL;
    p1_fault     AT %IX100.5 : BOOL;
    p2_fault     AT %IX100.6 : BOOL;
    lshh         AT %IX100.7 : BOOL;
    heater_on    AT %IX100.8 : BOOL;
    sis_trip_fb  AT %IX100.9 : BOOL;
    sis_armed_fb AT %IX100.10 : BOOL;
    level1       AT %IW100 : UINT;   (* LT-101 (conduite), pour le diagnostic *)
    q_in         AT %IW101 : UINT;
    q_out        AT %IW102 : UINT;
    p1_speed_fb  AT %IW103 : UINT;
    valve_fb     AT %IW104 : UINT;
    p2_speed_fb  AT %IW105 : UINT;
    temp1        AT %IW106 : UINT;
    level2       AT %IW107 : UINT;   (* LT-102 (sécurité), mm *)
    temp2        AT %IW108 : UINT;   (* TT-102 (sécurité), 0,1 °C *)
    (* --- Sorties vers le procédé (coils 3..5, HR 4) --- *)
    pumps_permit  AT %QX100.0 : BOOL;
    heater_permit AT %QX100.1 : BOOL;
    drain_open    AT %QX100.2 : BOOL;
    heartbeat_out AT %QW100 : UINT;
    (* --- Paramètres --- *)
    lvl_trip     AT %MW0 : UINT;     (* HR 1024 : seuil niveau très haut, mm (défaut 1750) *)
    lvl_hyst     AT %MW1 : UINT;     (* HR 1025 : réarmement niveau, mm (défaut 150) *)
    temp_trip    AT %MW2 : UINT;     (* HR 1026 : seuil température, 0,1 °C (défaut 600) *)
    temp_hyst    AT %MW3 : UINT;     (* HR 1027 : réarmement température, 0,1 °C (défaut 100) *)
    low_trip     AT %MW4 : UINT;     (* HR 1028 : niveau très bas, mm (défaut 150) *)
    discrep_mm   AT %MW5 : UINT;     (* HR 1029 : écart LT-101/LT-102 toléré, mm (défaut 100) *)
    bypass       AT %MW6 : UINT;     (* HR 1030 : 1 = sécurité inhibée (maintenance) *)
    (* --- État publié --- *)
    lvl_state    AT %MW7 : UINT;     (* HR 1031 : déclenchement niveau très haut actif *)
    temp_state   AT %MW8 : UINT;     (* HR 1032 : déclenchement température actif *)
    low_state    AT %MW9 : UINT;     (* HR 1033 : déclenchement niveau très bas actif *)
    discrep_alarm AT %MW10 : UINT;   (* HR 1034 : alarme d'écart des capteurs de niveau *)
    trip_count   AT %MW11 : UINT;    (* HR 1035 : nombre de déclenchements *)
    heartbeat    AT %MW12 : UINT;    (* HR 1036 : copie du signal de vie *)
  END_VAR
  VAR
    (* --- Interne --- *)
    init_done : BOOL := FALSE;
    lvl_tr    : BOOL := FALSE;
    temp_tr   : BOOL := FALSE;
    low_tr    : BOOL := FALSE;
    any_old   : BOOL := FALSE;
    any_tr    : BOOL := FALSE;
    diff      : UINT := 0;
    t_discrep : TON;
    hb        : UINT := 0;
  END_VAR

  IF NOT init_done THEN
    IF lvl_trip = 0 THEN lvl_trip := 1750; END_IF;
    IF lvl_hyst = 0 THEN lvl_hyst := 150; END_IF;
    IF temp_trip = 0 THEN temp_trip := 600; END_IF;
    IF temp_hyst = 0 THEN temp_hyst := 100; END_IF;
    IF low_trip = 0 THEN low_trip := 150; END_IF;
    IF discrep_mm = 0 THEN discrep_mm := 100; END_IF;
    init_done := TRUE;
  END_IF;

  (* Signal de vie : change à chaque cycle de la tâche *)
  hb := hb + 1;
  heartbeat_out := hb;
  heartbeat := hb;

  (* Niveau très haut (verrouillé jusqu'au réarmement) *)
  IF lshh OR level2 >= lvl_trip THEN
    lvl_tr := TRUE;
  ELSIF level2 + lvl_hyst < lvl_trip THEN
    lvl_tr := FALSE;
  END_IF;

  (* Température très haute *)
  IF temp2 >= temp_trip THEN
    temp_tr := TRUE;
  ELSIF temp2 + temp_hyst < temp_trip THEN
    temp_tr := FALSE;
  END_IF;

  (* Niveau très bas : protection de la résistance *)
  IF level2 <= low_trip THEN
    low_tr := TRUE;
  ELSIF level2 > low_trip + 50 THEN
    low_tr := FALSE;
  END_IF;

  (* Diagnostic : cohérence des deux capteurs de niveau *)
  IF level1 > level2 THEN diff := level1 - level2; ELSE diff := level2 - level1; END_IF;
  t_discrep(IN := diff > discrep_mm, PT := T#5s);

  (* Sorties de sécurité *)
  IF bypass <> 0 THEN
    pumps_permit := TRUE;
    heater_permit := TRUE;
    drain_open := FALSE;
  ELSE
    pumps_permit := NOT lvl_tr;
    heater_permit := NOT (temp_tr OR low_tr);
    drain_open := lvl_tr;
  END_IF;

  (* Comptage des déclenchements (front montant) *)
  any_tr := lvl_tr OR temp_tr OR low_tr;
  IF any_tr AND NOT any_old THEN trip_count := trip_count + 1; END_IF;
  any_old := any_tr;

  (* État publié *)
  IF lvl_tr THEN lvl_state := 1; ELSE lvl_state := 0; END_IF;
  IF temp_tr THEN temp_state := 1; ELSE temp_state := 0; END_IF;
  IF low_tr THEN low_state := 1; ELSE low_state := 0; END_IF;
  IF t_discrep.Q THEN discrep_alarm := 1; ELSE discrep_alarm := 0; END_IF;
END_PROGRAM


CONFIGURATION Config0
  RESOURCE Res0 ON PLC
    TASK Main(INTERVAL := T#50ms, PRIORITY := 0);
    PROGRAM Inst0 WITH Main : plc3_securite;
  END_RESOURCE
END_CONFIGURATION
