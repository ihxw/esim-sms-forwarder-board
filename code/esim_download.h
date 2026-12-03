#ifndef ESIM_DOWNLOAD_H
#define ESIM_DOWNLOAD_H

#include <Arduino.h>

bool esimDownloadActive();
bool esimStartDownload(String activationCode, String confirmationCode, String &error);
String esimDownloadJson();
void esimDownloadLoop();

#endif
