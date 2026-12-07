# Zeek policy of the testbed: industrial and IIoT protocols, JSON journals.
@load base/frameworks/notice
@load base/protocols/conn
@load base/protocols/modbus
# MQTT: loaded by mqtt.zeek, generated at build time according to the location of the analyzer in this
# Zeek version (policy/protocols/mqtt up to Zeek 6, base/ afterwards)
@load ./mqtt
@load packages                       # ICSNPP: modbus_detailed (+ opcua_binary if compiled)
# v3 collection: HTTP (OpenPLC web on 8080, recognized by signature) and digests of the
# transferred files (SHA-256 of the uploaded program in files.log, content not extracted)
@load base/protocols/http
@load frameworks/files/hash-all-files            # MD5 and SHA-1
# full MQTT payload in mqtt_publish.log (100 bytes by default, measurements cut)
redef MQTT::max_payload_size = 4096;

# SHA-256 as well (ticket digest); hash-all-files only computes MD5 and SHA-1
event file_new(f: fa_file)
    {
    Files::add_analyzer(f, Files::ANALYZER_SHA256);
    }

redef LogAscii::use_json = T;        # one JSON line per event, easier to parse
redef ignore_checksums = T;          # checksums not computed on the Docker bridges

# Testbed ports: Modbus 502, MQTT 1883, OPC UA 4840 (OPC UA: recognized by ICSNPP)
