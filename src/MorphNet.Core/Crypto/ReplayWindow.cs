namespace MorphNet.Core.Crypto;

/// <summary>
/// Класс для проверки повторного воспроизведения пакетов от WireGuard. Он поддерживает окно из 64 пакетов и проверяет, был ли пакет уже получен или является новым.
/// </summary>
internal class ReplayWindow
{
    private const int WindowSize = 64; //размер окна в битах
    private ulong _max; //максимальное значение окна
    private ulong _mask; //маска для проверки

    //проверка
    public bool Check(ulong seq)
    {
        if (seq == 0)
        {
            return false; //ноль не разрешен
        }

        if (seq > _max)
        {
            return true; //новый пакет, разрешен
        }

        var diff = _max - seq; //разница между максимальным и текущим значением

        if (diff >= WindowSize)
        {
            return false; //слишком старый пакет, запрещен из 64
        }

        return (_mask & (1UL << (int)diff)) == 0; //проверка маски
    }

    public void Mark(ulong seq)
    {
        if (seq == 0)
        {
            return;
        }

        if (seq > _max)
        {
            //сдвиг маски и обновление максимального значения
            var shift = seq - _max;
            _mask = shift >= WindowSize ? 1UL : (_mask << (int)shift) | 1UL;
            _max = seq;
        }
        else
        {
            var diff = _max - seq;
            if (diff < WindowSize)
            {
                _mask |= 1UL << (int)diff; //установка бита в маске
            }
        }
    }

}
