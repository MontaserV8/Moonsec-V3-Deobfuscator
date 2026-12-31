local function loadRemoteScript()
  local v1 = upv_0:Destroy()
  v1 = game:GetService("StarterGui").SetCore
  local v2 = "SendNotification"
  local v3 = {
    Title = "تحميل السكربت... ",
    Text = "",
    Icon = "",
    Duration = 2,
  }
  v1(v4, v2, v3)
  loadstring(game.HttpGet(v2, "https://raw.githubusercontent.com/Au0yX/test/main/Arab"))()
end

local function helper()
  upv_0:Destroy()
end

local function loadRemoteScript1()
  local v1 = upv_0:Destroy()
  v1 = game:GetService("StarterGui").SetCore
  local v2 = "SendNotification"
  local v3 = {
    Title = "Loading... ",
    Text = "",
    Icon = "",
    Duration = 2,
  }
  v1(v4, v2, v3)
  loadstring(game.HttpGet(v2, "https://raw.githubusercontent.com/Au0yX/test/main/english"))()
end

local screenGui = Instance.new("ScreenGui")
local playerGui = game.Players.LocalPlayer:WaitForChild("PlayerGui")
screenGui.Parent = playerGui
playerGui = Instance.new("Frame")
local sizeOrPos = UDim2.new(0, 300, 0, 200)
playerGui.Size = sizeOrPos
sizeOrPos = UDim2.new(0.5, 0, 0.5, 0)
playerGui.Position = sizeOrPos
sizeOrPos = Vector2.new(0.5, 0.5)
playerGui.AnchorPoint = sizeOrPos
sizeOrPos = Color3.fromRGB(0, 0, 0)
playerGui.BackgroundColor3 = sizeOrPos
playerGui.BorderSizePixel = 0
playerGui.BackgroundTransparency = 0.1
playerGui.Active = true
playerGui.Draggable = true
playerGui.Parent = screenGui
sizeOrPos = Instance.new("UICorner")
local udim = UDim.new(0, 10)
sizeOrPos.CornerRadius = udim
sizeOrPos.Parent = playerGui
udim = Instance.new("UIStroke")
udim.Parent = playerGui
local color = Color3.fromRGB(0, 150, 255)
udim.Color = color
udim.Thickness = 2
color = Instance.new("TextButton")
local udim1 = UDim2.new(0, 30, 0, 30)
color.Size = udim1
udim1 = UDim2.new(1, -30, 0, 0)
color.Position = udim1
color.BackgroundTransparency = 1
color.Text = "×"
color.TextScaled = true
udim1 = Color3.fromRGB(255, 255, 255)
color.TextColor3 = udim1
color.Parent = playerGui
udim1 = color.MouseButton1Click:Connect(helper)
udim1 = Instance.new("TextLabel")
local udim2 = UDim2.new(1, 0, 0, 20)
udim1.Size = udim2
udim2 = UDim2.new(0, 5, 0.2, 0)
udim1.Position = udim2
udim1.Text = "Xhub | Murder Mystery"
udim1.TextSize = 16
udim2 = Color3.fromRGB(255, 255, 255)
udim1.TextColor3 = udim2
udim1.BackgroundTransparency = 1
udim2 = Enum.Font.Gotham
udim1.Font = udim2
udim1.Parent = playerGui
udim2 = Instance.new("TextLabel")
local udim3 = UDim2.new(1, 0, 0, 20)
udim2.Size = udim3
udim3 = UDim2.new(0, 0, 0.3, 0)
udim2.Position = udim3
udim2.Text = "What is your language?"
udim2.TextSize = 16
udim3 = Color3.fromRGB(255, 255, 255)
udim2.TextColor3 = udim3
udim2.BackgroundTransparency = 1
udim2.Parent = playerGui
udim3 = Instance.new("TextButton")
local udim4 = UDim2.new(0.35, 0, 0.15, 0)
udim3.Size = udim4
udim4 = UDim2.new(0.1, 0, 0.5, 0)
udim3.Position = udim4
udim4 = Color3.fromRGB(50, 50, 50)
udim3.BackgroundColor3 = udim4
udim3.Text = "العربية"
udim3.TextSize = 16
udim4 = Color3.fromRGB(255, 255, 255)
udim3.TextColor3 = udim4
udim3.Parent = playerGui
udim4 = Instance.new("UICorner")
local udim5 = UDim.new(0, 5)
udim4.CornerRadius = udim5
udim4.Parent = udim3
udim5 = Instance.new("TextButton")
local udim6 = UDim2.new(0.35, 0, 0.15, 0)
udim5.Size = udim6
udim6 = UDim2.new(0.55, 0, 0.5, 0)
udim5.Position = udim6
udim6 = Color3.fromRGB(50, 50, 50)
udim5.BackgroundColor3 = udim6
udim5.Text = "English"
udim5.TextSize = 16
udim6 = Color3.fromRGB(255, 255, 255)
udim5.TextColor3 = udim6
udim5.Parent = playerGui
udim6 = Instance.new("UICorner")
local udim7 = UDim.new(0, 5)
udim6.CornerRadius = udim7
udim6.Parent = udim5
udim7 = Instance.new("TextLabel")
local udim8 = UDim2.new(1, 0, 0, 15)
udim7.Size = udim8
udim8 = UDim2.new(0, 0, 0.85, 0)
udim7.Position = udim8
udim7.Text = "By xdeveloper"
udim7.TextSize = 12
udim8 = Color3.fromRGB(255, 255, 255)
udim7.TextColor3 = udim8
udim7.BackgroundTransparency = 1
udim7.Parent = playerGui
udim8 = udim3.MouseButton1Click:Connect(loadRemoteScript)
udim5.MouseButton1Click:Connect(loadRemoteScript1)
