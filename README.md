
# OSCP Toolkit

This repo holds a small suite of tools made for usage during the OSCP exam. These are mostly vibecoded.

## rafinha-scan.sh

Rafinha is a script based on the older [nmapAutomator](https://github.com/21y4d/nmapAutomator), with a few more features.
- Allows for scanning of multiple targets at the same time;
- Made for faster scanning: as soon as a service port is found, related service scans start immediatly;
- Outputs its results in an organised manner, so that it can be digested by other tools, such as an automated assessment app, such as the bundled kikinho.

## kikinho-report.sh

Kikinho uses the .xsl file as a template to generate an easy to read html file containing the results extracted with rafinha. 
- Kikinho can be used while rafinha is running;
- Allows for an organised view by scanned services, ports and hosts;
- Easy to use.

