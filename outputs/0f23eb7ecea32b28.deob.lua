local function findTarget()
  local function findTarget1()
    if true then
      local v1 = game:GetService("Players").LocalPlayer.Character:FindFirstChildOfClass("Humanoid").ChangeState
      local v2 = "Jumping"
    end
    v1(v3, v2)
  end

  local flag = true
  game:GetService("UserInputService").JumpRequest:connect(findTarget1)
end

local function sendRemote()
  local tbl = {}
  local inf = math.huge
  tbl[1] = inf
  inf = game:GetService("ReplicatedStorage"):WaitForChild("RemoteEvents"):WaitForChild("WinsGiver").FireServer
  unpack(tbl)
  inf(v3)
end

local function sendRemote1()
  local tbl = {}
  tbl[1] = 10
  local v2 = game:GetService("ReplicatedStorage").RemoteEvents.GiveSpins.FireServer
  unpack(tbl)
  v2(v3)
end

local function moveCharacter()
  local hrp = game.Players.LocalPlayer.Character.HumanoidRootPart
  local v1 = CFrame.new
  local v2 = -489.746216
  local v3 = 9236.58105
  local v4 = -18222.2852
  local v5 = 0
  local v6 = 0
  local v7 = -1
  v1 = v1(v2, v3, v4, v5, v6, v7, -1, 0, 0, 0, 1, 0)
  hrp.CFrame = v1
end

local function helper()
  setclipboard("https://discord.gg/EmYm5wFggs")
end

local function sendRemote2()
  local tbl = {}
  tbl[1] = "Island25"
  local v2 = game:GetService("ReplicatedStorage"):WaitForChild("RemoteEvents"):WaitForChild("UpdOwnedIsland").FireServer
  unpack(tbl)
  v2(v3)
end

local function helper1(arg1)
  local humanoid = game.Players.LocalPlayer.Character.Humanoid
  humanoid.WalkSpeed = arg1
end

local function sendRemote3()
  local tbl = {}
  local inf = math.huge
  tbl[1] = inf
  inf = game:GetService("ReplicatedStorage"):WaitForChild("RemoteEvents"):WaitForChild("AddFans").FireServer
  unpack(tbl)
  inf(v3)
end

local v1 = loadstring
local v2 = game.HttpGet
local url = "https://github.com/dawid-scripts/Fluent/releases/latest/download/main.lua"
v1 = v1(v2(chunk, url))()
v2 = loadstring
local chunk = game.HttpGet
local url1 = "https://raw.githubusercontent.com/dawid-scripts/Fluent/master/Addons/SaveManager.lua"
v2 = v2(chunk(url, url1))()
chunk = loadstring(game.HttpGet(url1, "https://raw.githubusercontent.com/dawid-scripts/Fluent/master/Addons/InterfaceManager.lua"))()
url = v1.CreateWindow
local v5 = {
  Title = "LN Hub | Viral Simulator",
  SubTitle = "LN Hub Reborn",
  TabWidth = 160,
}
local sizeOrPos = UDim2.fromOffset(500, 380)
v5.Size = sizeOrPos
v5.Acrylic = false
v5.Theme = "Dark"
sizeOrPos = Enum.KeyCode.LeftControl
v5.MinimizeKey = sizeOrPos
url = url(url1, v5)
url1 = {}
v5 = url.AddTab
local v6 = {
  Title = "Main",
  Icon = "gem",
}
v5 = v5(sizeOrPos, v6)
url1.Main = v5
v5 = url.AddTab
v6 = {
  Title = "Misc",
  Icon = "disc",
}
v5 = v5(sizeOrPos, v6)
url1.Misc = v5
v5 = url.AddTab
v6 = {
  Title = "Player",
  Icon = "user",
}
v5 = v5(sizeOrPos, v6)
url1.Player = v5
v5 = url.AddTab
v6 = {
  Title = "Credit",
  Icon = "thumbs-up",
}
v5 = v5(sizeOrPos, v6)
url1.Credit = v5
v5 = url1.Main.AddParagraph
v6 = {
  Title = "Note * ",
  Content = "Don't Rebirth/Cancels or you will go in nan",
}
v5(sizeOrPos, v6)
v5 = url1.Main.AddButton
v6 = {
  Title = "Inf Fans (Server-Side)",
  Description = "Check Tab and there you go Inf Fans",
}
local v7 = sendRemote3
v6.Callback = v7
v5(sizeOrPos, v6)
v5 = url1.Main.AddButton
v6 = {
  Title = "Inf Wins (Server-Side)",
  Description = "",
}
v7 = sendRemote
v6.Callback = v7
v5(sizeOrPos, v6)
v5 = url1.Misc.AddButton
v6 = {
  Title = "Unlock The Last Island",
  Description = "",
}
v7 = sendRemote2
v6.Callback = v7
v5(sizeOrPos, v6)
v5 = url1.Misc.AddButton
v6 = {
  Title = "Teleport To The Last Island",
  Description = "First Use The Button Over Me Or It won't work",
}
v7 = moveCharacter
v6.Callback = v7
v5(sizeOrPos, v6)
v5 = url1.Misc.AddButton
v6 = {
  Title = "Give Spins (Server-Side)",
  Description = "10 Spins Per Click",
}
v7 = sendRemote1
v6.Callback = v7
v5(sizeOrPos, v6)
v5 = url1.Player.AddButton
v6 = {
  Title = "Inf Jump",
  Description = "Jump Infinitly",
}
v7 = findTarget
v6.Callback = v7
v5(sizeOrPos, v6)
v5 = url1.Player.AddSlider
v6 = "Walkspeed"
v7 = {
  Title = "Walkspeed",
  Description = "Changes ur speed",
  Default = 2,
  Min = 30,
  Max = 500,
  Rounding = 1,
  ValueName = "Speed",
}
local v8 = helper1
v7.Callback = v8
v5 = v5(sizeOrPos, v6, v7)
sizeOrPos = url1.Credit.AddParagraph
v7 = {
  Title = "Note * ",
  Content = "Join The Discord For More Updates And Scripts",
}
sizeOrPos(v6, v7)
sizeOrPos = url1.Credit.AddButton
v7 = {
  Title = "Discord Link",
  Description = "Join Discord to Support me",
}
v8 = helper
v7.Callback = v8
sizeOrPos(v6, v7)
sizeOrPos = url1.Credit.AddParagraph
v7 = {
  Title = "Owners of Ln Hub",
  Content = "Tottalynotno6 & 91ba",
}
sizeOrPos(v6, v7)
