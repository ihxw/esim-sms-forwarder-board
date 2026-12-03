#ifndef ESIM_MANAGER_H
#define ESIM_MANAGER_H

#include "globals.h"

void esimManagerBegin();
void esimManagerLoop();
bool esimRefreshProfiles(String &error, bool allowBeforeSimReady = false);
bool esimProfilesLoaded();
void esimManagerInvalidateProfiles();
void esimManagerResetCapability();
bool esimCapabilityKnown();
bool esimIsSupported();
const char* esimModeName();
String esimProfilesJson();
bool esimStartSwitch(const String &profileId, String &message);
// Returns cached EID hex string, or empty string with error set.
String esimGetEid(String &error, bool allowBeforeSimReady = false);
bool esimDeleteProfile(const String &profileId, String &message);
// The provisioning job owns the modem while using this channel.
int esimOpenProvisioningChannel(String &error);
bool esimProvisioningApdu(int channel, const String &command, String &data,
                          uint16_t &status, String &error);
void esimCloseProvisioningChannel(int channel);
bool esimIsBusy();
String esimActiveProfileLabel();
// Stable, inbox-friendly receiver label. Includes a masked ICCID tail when
// available so profiles with the same display name remain distinguishable.
String esimActiveProfileSmsLabel();
String esimJobJson();

#endif
