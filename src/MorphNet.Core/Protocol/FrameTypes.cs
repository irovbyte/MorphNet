namespace MorphNet.Core.Protocol;

public enum FrameType : byte
{
    Data = 1, //тип кадра данных
    Ack = 2, //квитанция доставки
    Ctrl = 3, //тип кадра управления
    Chaff = 4, //тип кадра мешающего трафика шума
    Ping = 5, //задержка кадра пинга
}

public enum UnpackStatus : byte
{
    Ok = 0, //кадр успешно распакован
    NeedMoreData = 1, //необходимо больше данных для распаковки кадра
    Replay = 2, //кадр является повторным воспроизведением
    BadAuth = 3, //неверная аутентификация кадра
}
