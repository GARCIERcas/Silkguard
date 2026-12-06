// Shows the number of blocked ad requests on the toolbar icon, per tab, and
// keeps the ad ruleset in line with the saved settings. Chrome re-enables static
// rulesets from the manifest after an update, so the saved state is reapplied.
async function sync() {
  chrome.declarativeNetRequest.setExtensionActionOptions({ displayActionCountAsBadgeText: true });
  const { enabled = true, shields = {} } = await chrome.storage.local.get(["enabled", "shields"]);
  const on = enabled && shields.ads !== false;
  await chrome.declarativeNetRequest.updateEnabledRulesets(on ? { enableRulesetIds: ["ads"] } : { disableRulesetIds: ["ads"] });
}

chrome.runtime.onInstalled.addListener(sync);
chrome.runtime.onStartup.addListener(sync);
