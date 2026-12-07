# FUXA HMI 1.3.4 + preinstalled Modbus driver.
# FUXA installs its drivers ("plugins") on demand from npm: impossible on an
# internal network without Internet, so the modbus-serial driver is added at build time.
FROM frangoteam/fuxa:1.3.4
WORKDIR /usr/src/app/FUXA/server
RUN npm install --no-save --no-audit --no-fund modbus-serial@8.0.19 \
 && node -e "require('modbus-serial')" \
 && npm cache clean --force
