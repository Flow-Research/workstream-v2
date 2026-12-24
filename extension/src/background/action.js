// Open the wallet in a full tab when the extension icon is clicked.
chrome.action.onClicked.addListener(() => {
  void chrome.tabs.create({ url: chrome.runtime.getURL("popup.html") });
});
