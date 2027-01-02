cask "zaiq" do
  version "1.13.0"
  sha256 :no_check # Replace with release SHA256SUMS.txt digest for ZaiQ-v#{version}-universal.dmg when publishing tap

  url "https://github.com/JuanCG13/zaiq/releases/download/v#{version}/ZaiQ-v#{version}-universal.dmg"
  name "ZaiQ"
  desc "Zero-dependency native C11 AI agent harness and Obsidian Precision desktop workbench"
  homepage "https://github.com/JuanCG13/zaiq"

  depends_on macos: ">= :monterey"

  app "ZaiQ.app"
  binary "#{appdir}/ZaiQ.app/Contents/MacOS/zaiq-engine", target: "zaiq"

  zap trash: [
    "~/.zaiq",
    "~/Library/Preferences/dev.zaiq.desktop.plist",
  ]
end
